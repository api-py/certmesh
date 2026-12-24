"""Venafi Trust Protection Platform, Web SDK."""

from __future__ import annotations

import base64
import binascii
import logging
import re
from collections.abc import Callable, Iterator, Mapping
from typing import Any

import requests

from certmesh.config import VenafiSection
from certmesh.crypto import bundle_for_csr, certificate_text
from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    InputError,
    NotFoundError,
    RejectedError,
    TransientError,
    ValidationError,
)
from certmesh.files import safe_name
from certmesh.models import (
    Certificate,
    CertificateQuery,
    IssueRequest,
    Provider,
    RevocationReason,
    Submission,
)
from certmesh.providers.parsing import matches, moment, names, section
from certmesh.transport import Send, json_object

logger = logging.getLogger(__name__)

PAGE_SIZE = 100
GUID = re.compile(r"\{?[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}?")
ROOT = "\\VED\\"
REASONS: Mapping[RevocationReason, int] = {
    "unspecified": 0,
    "key_compromise": 1,
    "affiliation_changed": 3,
    "superseded": 4,
    "cessation_of_operation": 5,
}


def venafi_login(
    anonymous: Send,
    settings: VenafiSection,
    account: Callable[[], tuple[str, str]],
) -> Callable[[], tuple[Mapping[str, str], float]]:
    """Create the function that obtains an access token and its lifetime."""

    def login() -> tuple[Mapping[str, str], float]:
        username, password = account()
        body = {
            "client_id": settings.client_id,
            "username": username,
            "password": password,
            "scope": settings.scope,
        }
        try:
            answer = json_object(
                anonymous("POST", "/vedauth/authorize/oauth", json=body, idempotent=True)
            )
        except RejectedError as exc:
            raise AuthenticationError(str(exc)) from exc
        token = answer.get("access_token")
        if not token:
            raise AuthenticationError("venafi: the login response contains no token")
        return {"Authorization": f"Bearer {token}"}, float(answer.get("expires_in") or 3600)

    return login


def make_venafi(
    send: Send, settings: VenafiSection, submit_seconds: float, settle_seconds: float
) -> Provider:
    """Create the Venafi provider. Its reference is the distinguished name."""

    def list_certificates(query: CertificateQuery) -> Iterator[Certificate]:
        offset = 0
        while True:
            page = json_object(
                send(
                    "GET",
                    "/vedsdk/certificates/",
                    params={"Limit": PAGE_SIZE, "Offset": offset},
                )
            )
            found = page.get("Certificates") or []
            for entry in found:
                certificate = _certificate(entry, section(entry, "X509"))
                if matches(query.common_name, certificate.common_name) and matches(
                    query.status, certificate.status
                ):
                    yield certificate
            offset += len(found)
            if len(found) < PAGE_SIZE:
                return

    def describe(certificate_id: str) -> Certificate:
        if not GUID.fullmatch(certificate_id):
            raise InputError(f"venafi: {certificate_id!r} is not a GUID")
        body = json_object(send("GET", f"/vedsdk/certificates/{certificate_id}"))
        return _certificate({"Guid": certificate_id, **body}, section(body, "CertificateDetails"))

    def submit(csr_pem: str, request: IssueRequest) -> Submission:
        try:
            return order(csr_pem, request)
        except RejectedError:
            # The refusal is certain, so the order may be repeated once its cause is gone.
            if not heal(request.renewal_of or _expected_dn(settings, request)):
                raise
            return order(csr_pem, request)

    def order(csr_pem: str, request: IssueRequest) -> Submission:
        if request.renewal_of:
            answer = json_object(
                send(
                    "POST",
                    "/vedsdk/certificates/renew",
                    json={"CertificateDN": request.renewal_of, "PKCS10": csr_pem},
                )
            )
            if not answer.get("Success"):
                raise RejectedError(f"venafi: {answer.get('Error') or 'the renewal was refused'}")
            reference = request.renewal_of
        else:
            answer = json_object(
                send(
                    "POST",
                    "/vedsdk/certificates/request",
                    json={
                        "PolicyDN": _policy(settings),
                        "ObjectName": _object_name(request),
                        "PKCS10": csr_pem,
                    },
                )
            )
            reference = str(answer.get("CertificateDN") or _expected_dn(settings, request))
        return Submission(reference, "pending", str(answer.get("Guid") or ""))

    def poll(reference: str, csr_pem: str) -> Submission:
        response = retrieve(reference)
        body = json_object(response)
        if response.status_code >= 500:
            return Submission(reference, "rejected", message=str(body.get("Status", "")))
        text = _decode(str(body.get("CertificateData") or ""))
        if response.status_code == 202 or not text:
            if settings.approve_tickets:
                approve(reference)
            return Submission(reference, "pending", message=str(body.get("Status", "")))
        if not _belongs(text, csr_pem):
            raise NotFoundError("venafi: the previous certificate is current")
        return Submission(reference, "issued", pem=text)

    def retrieve(reference: str) -> requests.Response:
        try:
            return send(
                "POST",
                "/vedsdk/certificates/retrieve",
                json={"CertificateDN": reference, "Format": "Base64", "IncludeChain": True},
                idempotent=True,
                accept=_in_error_state,
            )
        except RejectedError as exc:
            if "does not exist" not in str(exc):
                raise
            raise NotFoundError(str(exc)) from exc  # Venafi answers 400, not 404

    def heal(reference: str) -> bool:
        """Clear an error state, because the object refuses new requests until then.

        This happens only right before a new request, when nothing is under way any more.
        """
        try:
            if retrieve(reference).status_code < 500:
                return False
            send(
                "POST",
                "/vedsdk/certificates/reset",
                json={"CertificateDN": reference, "Restart": False},
                idempotent=True,
            )
        except CertmeshError as exc:
            logger.warning("error state not cleared", extra={"reason": str(exc)})
            return False
        return True

    def approve(reference: str) -> None:
        answer = json_object(
            send(
                "POST",
                "/vedsdk/workflow/ticket/enumerate",
                json={"ObjectDN": reference},
                idempotent=True,
            )
        )
        for ticket in answer.get("GUIDs") or []:
            send(
                "POST",
                "/vedsdk/workflow/ticket/updatestatus",
                json={
                    "GUID": ticket,
                    "Status": "Approved",
                    "Explanation": settings.approval_reason,
                },
                idempotent=True,
            )

    def find(csr_pem: str, request: IssueRequest) -> str | None:
        reference = request.renewal_of or _expected_dn(settings, request)
        try:
            state = poll(reference, csr_pem)
        except (NotFoundError, RejectedError):
            return None
        if state.state == "rejected":
            heal(reference)
            return None
        return reference

    def check() -> None:
        _policy(settings)
        send("GET", "/vedauth/authorize/verify")

    def download(certificate_id: str) -> str:
        body = json_object(
            send(
                "POST",
                "/vedsdk/certificates/retrieve",
                json={
                    "CertificateDN": distinguished_name(certificate_id),
                    "Format": "Base64",
                    "IncludeChain": True,
                },
                idempotent=True,
            )
        )
        text = _decode(str(body.get("CertificateData") or ""))
        if not text:
            raise TransientError(f"venafi: not available yet, {body.get('Status', '')}")
        return text

    def distinguished_name(certificate_id: str) -> str:
        if certificate_id.startswith(ROOT):
            return certificate_id
        return describe(certificate_id).reference

    def revoke(certificate_id: str, reason: RevocationReason, comment: str) -> None:
        answer = json_object(
            send(
                "POST",
                "/vedsdk/certificates/revoke",
                json={
                    "CertificateDN": distinguished_name(certificate_id),
                    "Reason": REASONS[reason],
                    "Comments": comment,
                },
                idempotent=True,
            )
        )
        if not answer.get("Success"):
            raise RejectedError(f"venafi: {answer.get('Error') or 'the revocation was refused'}")

    return Provider(
        name="venafi",
        list_certificates=list_certificates,
        describe=describe,
        submit=submit,
        poll=poll,
        find=find,
        download=download,
        revoke=revoke,
        check=check,
        submit_seconds=submit_seconds,
        settle_seconds=settle_seconds,
    )


def _certificate(entry: dict[str, Any], details: dict[str, Any]) -> Certificate:
    alternatives = section(details, "SANS") or section(details, "SubjectAltName")
    dn = str(entry.get("DN", ""))
    return Certificate(
        provider="venafi",
        id=str(entry.get("Guid", "")),
        common_name=str(details.get("CN") or entry.get("Name", "")),
        reference=dn,
        sans=names(alternatives.get("DNS") or alternatives.get("dns") or ()),
        serial=str(details.get("Serial", "")),
        status=str(section(entry, "ProcessingDetails").get("Status", "")),
        not_before=moment(details.get("ValidFrom")),
        not_after=moment(details.get("ValidTo")),
        attributes={"dn": dn},
    )


def _in_error_state(response: requests.Response) -> bool:
    """Venafi reports a certificate it cannot process as HTTP 500 with the stage it is in.

    That is an answer about one certificate and not an outage of the platform.
    """
    if response.status_code != 500:
        return False
    try:
        return "Stage" in json_object(response)
    except TransientError:
        return False


def _policy(settings: VenafiSection) -> str:
    if not settings.policy_dn.startswith(ROOT):
        raise ConfigurationError("venafi.policy_dn (CM_VENAFI_POLICY_DN) must start with \\VED\\")
    return settings.policy_dn.rstrip("\\")


def _object_name(request: IssueRequest) -> str:
    return safe_name(request.name or request.common_name)


def _expected_dn(settings: VenafiSection, request: IssueRequest) -> str:
    return f"{_policy(settings)}\\{_object_name(request)}"


def _decode(data: str) -> str:
    if not data or "BEGIN CERTIFICATE" in data:
        return data
    try:
        return certificate_text(base64.b64decode(data, validate=True))
    except (binascii.Error, ValueError) as exc:
        raise TransientError("venafi: the certificate data is not valid base64") from exc


def _belongs(text: str, csr_pem: str) -> bool:
    try:
        bundle_for_csr(text, csr_pem)
    except ValidationError:
        return False
    return True

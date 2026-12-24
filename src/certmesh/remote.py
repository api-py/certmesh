"""Providers that live behind a certmesh API.

The adapter implements the common provider interface, so every command works
the same way against a remote API. Private keys stay on this side: only the
signing request travels.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import quote

from certmesh.crypto import csr_fingerprint
from certmesh.errors import ConfigurationError, RejectedError, TransientError
from certmesh.models import (
    Certificate,
    CertificateQuery,
    IssueRequest,
    Provider,
    RevocationReason,
    Submission,
)
from certmesh.providers.parsing import moment, names
from certmesh.transport import Credentials, Send, json_object

PREFIX = "/v1"
STATES: dict[str, Any] = {"issued": "issued", "rejected": "rejected"}


def remote_credentials(secret: Callable[[str], str]) -> Credentials:
    """Bearer token, read again for every request because token files are rotated."""

    def headers() -> dict[str, str]:
        return {"Authorization": f"Bearer {secret('CM_REMOTE_TOKEN')}"}

    return Credentials(headers=headers, invalidate=lambda: True)


def make_remote_provider(send: Send, name: str) -> Provider:
    """Create a provider that forwards to the API."""
    certificates = f"{PREFIX}/providers/{quote(name)}/certificates"

    def list_certificates(query: CertificateQuery) -> Iterator[Certificate]:
        filters = {"common_name": query.common_name, "status": query.status}
        body = json_object(send("GET", certificates, params=filters))
        yield from (_certificate(item) for item in body["items"])

    def describe(certificate_id: str) -> Certificate:
        return _certificate(json_object(send("GET", _address(certificate_id))))

    def download(certificate_id: str) -> str:
        return send("GET", _address(certificate_id), params={"format": "pem"}).text

    def submit(csr_pem: str, request: IssueRequest) -> Submission:
        body = {
            "provider": name,
            "csr": csr_pem,
            "name": request.name,
            "renewal_of": request.renewal_of,
        }
        # The API recognises a repeated signing request, so this is safe to resend.
        try:
            answer = json_object(send("POST", f"{PREFIX}/requests", json=body, idempotent=True))
        except RejectedError as exc:
            if exc.code != "409":
                raise
            # Another copy of this request is being recorded, so the key must stay.
            raise TransientError(f"the request is being recorded, {exc}") from exc
        return _submission(answer)

    def poll(reference: str, _csr_pem: str) -> Submission:
        return _submission(json_object(send("GET", f"{PREFIX}/requests/{quote(reference)}")))

    def find(csr_pem: str, _request: IssueRequest) -> str | None:
        return csr_fingerprint(csr_pem)

    def revoke(certificate_id: str, reason: RevocationReason, comment: str) -> None:
        body = {
            "provider": name,
            "certificate_id": certificate_id,
            "reason": reason,
            "comment": comment,
        }
        send("POST", f"{PREFIX}/revocations", json=body, idempotent=True)

    def check() -> None:
        if name not in json_object(send("GET", f"{PREFIX}/providers")):
            raise ConfigurationError(f"provider {name} is not enabled on the server")

    def _address(certificate_id: str) -> str:
        return f"{certificates}/{quote(certificate_id, safe=':/')}"

    return Provider(
        name=name,
        list_certificates=list_certificates,
        describe=describe,
        submit=submit,
        poll=poll,
        find=find,
        download=download,
        revoke=revoke,
        check=check,
        repeatable=True,
    )


def _submission(body: dict[str, Any]) -> Submission:
    return Submission(
        reference=str(body["id"]),
        state=STATES.get(body["stage"], "pending"),
        certificate_id=str(body.get("certificate_id", "")),
        pem=str(body.get("certificate_pem", "")),
        message=str(body.get("message", "")),
        renewal_reference=str(body.get("reference", "")),
    )


def _certificate(body: dict[str, Any]) -> Certificate:
    return Certificate(
        **{
            **body,
            "sans": names(body.get("sans")),
            "not_before": moment(body.get("not_before")),
            "not_after": moment(body.get("not_after")),
        }
    )

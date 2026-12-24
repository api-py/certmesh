"""HashiCorp Vault PKI secrets engine."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from certmesh.config import VaultPkiSection
from certmesh.crypto import bundle_from_pem
from certmesh.errors import ConfigurationError, NotFoundError, RejectedError, ValidationError
from certmesh.models import (
    Certificate,
    CertificateQuery,
    IssueRequest,
    Provider,
    RevocationReason,
    Submission,
)
from certmesh.providers.parsing import matches
from certmesh.transport import Send, json_object


def make_vault_pki(send: Send, settings: VaultPkiSection) -> Provider:
    """Create the Vault PKI provider. Its reference is the serial number."""
    mount = quote(settings.mount.strip("/"))

    def list_certificates(query: CertificateQuery) -> Iterator[Certificate]:
        try:
            body = json_object(send("LIST", f"/v1/{mount}/certs"))
        except NotFoundError:
            return
        for serial in (body.get("data") or {}).get("keys", []):
            certificate = describe(serial)
            if matches(query.common_name, certificate.common_name) and query.status in {
                "",
                certificate.status,
            }:
                yield certificate

    def read(certificate_id: str) -> dict[str, Any]:
        body = json_object(send("GET", f"/v1/{mount}/cert/{quote(certificate_id, safe=':')}"))
        data: dict[str, Any] = body.get("data") or {}
        return data

    def describe(certificate_id: str) -> Certificate:
        data = read(certificate_id)
        bundle = bundle_from_pem(str(data.get("certificate", "")))
        revoked = int(data.get("revocation_time") or 0)
        return Certificate(
            provider="vault-pki",
            id=certificate_id,
            common_name=bundle.common_name,
            reference=certificate_id,
            sans=bundle.sans,
            serial=bundle.serial,
            status="revoked" if revoked else "issued",
            not_before=bundle.not_before,
            not_after=bundle.not_after,
            attributes={"revoked_at": datetime.fromtimestamp(revoked, UTC).isoformat()}
            if revoked
            else {},
        )

    def require_role() -> None:
        if not settings.role:
            raise ConfigurationError("vault_pki.role (CM_VAULT_PKI_ROLE) is not set")

    def check() -> None:
        require_role()
        send("GET", "/v1/auth/token/lookup-self")

    def submit(csr_pem: str, request: IssueRequest) -> Submission:
        require_role()
        response = send(
            "POST",
            f"/v1/{mount}/sign/{quote(settings.role, safe='')}",
            json={
                "csr": csr_pem,
                "common_name": request.common_name,
                "ttl": settings.ttl,
                "format": "pem",
            },
        )
        data = json_object(response).get("data") or {}
        chain = data.get("ca_chain") or [data.get("issuing_ca", "")]
        serial = str(data.get("serial_number", ""))
        return Submission(
            reference=serial,
            state="issued",
            certificate_id=serial,
            pem="\n".join([str(data.get("certificate", "")), *map(str, chain)]),
        )

    def download(certificate_id: str) -> str:
        return str(read(certificate_id).get("certificate", ""))

    def revoke(certificate_id: str, _reason: RevocationReason, _comment: str) -> None:
        try:
            send(
                "POST",
                f"/v1/{mount}/revoke",
                json={"serial_number": certificate_id},
                idempotent=True,
            )
        except RejectedError as exc:
            if "not found" in str(exc):
                raise NotFoundError(f"vault-pki: {certificate_id} does not exist") from exc
            raise

    def poll(reference: str, _csr_pem: str) -> Submission:
        raise ValidationError(f"vault-pki signs at once, {reference} cannot be pending")

    return Provider(
        name="vault-pki",
        list_certificates=list_certificates,
        describe=describe,
        submit=submit,
        poll=poll,
        download=download,
        revoke=revoke,
        check=check,
        repeatable=True,
    )

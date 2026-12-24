"""DigiCert CertCentral, Services API version 2."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from datetime import datetime, timedelta
from typing import Any

from certmesh.config import DigicertSection
from certmesh.crypto import all_names, certificate_text, same_key
from certmesh.errors import (
    ConfigurationError,
    InputError,
    NotFoundError,
    OutcomeUnknownError,
    TransientError,
)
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

PAGE_SIZE = 100
LOOKUP_LIMIT = 50
CLOCK_TOLERANCE = timedelta(days=1)
REJECTED = frozenset({"canceled", "rejected", "revoked", "expired"})
REASONS: Mapping[RevocationReason, str] = {
    "unspecified": "unspecified",
    "key_compromise": "key_compromise",
    "affiliation_changed": "affiliation_change",
    "superseded": "superseded",
    "cessation_of_operation": "cessation_of_operation",
}


def make_digicert(
    send: Send, settings: DigicertSection, submit_seconds: float, settle_seconds: float
) -> Provider:
    """Create the DigiCert provider. Its reference is the order number."""

    def orders(filters: Mapping[str, str]) -> Iterator[dict[str, Any]]:
        offset = 0
        while True:
            page = json_object(
                send(
                    "GET",
                    "/order/certificate",
                    params={**filters, "limit": PAGE_SIZE, "offset": offset},
                )
            )
            found = page.get("orders") or []
            yield from found
            offset += PAGE_SIZE
            if not found or offset >= int(section(page, "page").get("total", 0)):
                return

    def list_certificates(query: CertificateQuery) -> Iterator[Certificate]:
        filters = {"filters[status]": query.status} if query.status else {}
        for order in orders(filters):
            certificate = _from_order(order)
            if certificate.id and matches(query.common_name, certificate.common_name):
                yield certificate

    def describe(certificate_id: str) -> Certificate:
        body = json_object(send("GET", f"/certificate/{_number(certificate_id)}"))
        return _certificate(body, order_id=str(body.get("order_id", "")), status=None)

    def require_product() -> None:
        if not settings.product:
            raise ConfigurationError("digicert.product (CM_DIGICERT_PRODUCT) is not set")

    def check() -> None:
        require_product()
        send("GET", "/order/certificate", params={"limit": 1})

    def submit(csr_pem: str, request: IssueRequest) -> Submission:
        require_product()
        body: dict[str, Any] = {
            "certificate": {
                "common_name": request.common_name,
                "dns_names": list(all_names(request.common_name, request.sans)),
                "csr": csr_pem,
                "signature_hash": settings.signature_hash,
            },
            "order_validity": {"days": settings.validity_days},
            "payment_method": settings.payment_method,
            "skip_approval": settings.skip_approval,
        }
        if settings.organisation_id:
            body["organization"] = {"id": settings.organisation_id}
        if request.renewal_of:
            body["renewal_of_order_id"] = int(_number(request.renewal_of))
        answer = json_object(send("POST", f"/order/certificate/{settings.product}", json=body))
        if not answer.get("id"):
            raise OutcomeUnknownError("digicert: the order response contains no order number")
        return Submission(reference=str(answer["id"]), state="pending")

    def poll(reference: str, _csr_pem: str) -> Submission:
        order = json_object(send("GET", f"/order/certificate/{_number(reference)}"))
        status = str(order.get("status", ""))
        certificate_id = str(section(order, "certificate").get("id") or "")
        if status in REJECTED:
            return Submission(reference, "rejected", message=f"the order is {status}")
        if status != "issued" or not certificate_id:
            return Submission(reference, "pending", certificate_id, message=status)
        try:
            text = download(certificate_id)
        except NotFoundError as exc:  # the order exists, so the certificate will follow
            raise TransientError(f"digicert: not available yet, {exc}") from exc
        return Submission(reference, "issued", certificate_id, text)

    def find(csr_pem: str, request: IssueRequest) -> str | None:
        candidates = [
            order
            for order in orders({"filters[common_name]": request.common_name})
            if not _older(order, request.requested_at)
        ]
        if len(candidates) > LOOKUP_LIMIT:
            raise OutcomeUnknownError(
                f"digicert: {len(candidates)} recent orders for {request.common_name}, "
                "check in CertCentral whether one belongs to this request"
            )
        for order in candidates:
            detail = json_object(send("GET", f"/order/certificate/{_number(str(order['id']))}"))
            other = section(detail, "certificate").get("csr")
            if not other:
                raise OutcomeUnknownError(
                    f"digicert: order {order['id']} does not show its signing request, "
                    "check in CertCentral whether it belongs to this one"
                )
            if same_key(csr_pem, str(other)):
                return str(order["id"])
        return None

    def download(certificate_id: str) -> str:
        path = f"/certificate/{_number(certificate_id)}/download/format/pem_all"
        text = certificate_text(send("GET", path, headers={"Accept": "*/*"}).content)
        if "BEGIN CERTIFICATE" not in text:
            raise TransientError("digicert: the download contains no certificate yet")
        return text

    def revoke(certificate_id: str, reason: RevocationReason, comment: str) -> None:
        send(
            "PUT",
            f"/certificate/{_number(certificate_id)}/revoke",
            json={
                "revocation_reason": REASONS[reason],
                "comments": comment,
                "skip_approval": settings.skip_approval,
            },
            idempotent=True,
        )

    return Provider(
        name="digicert",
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


def _older(order: dict[str, Any], than: datetime | None) -> bool:
    """Whether an order was certainly placed before a request existed."""
    placed = moment(order.get("date_created"))
    return bool(than and placed and placed < than - CLOCK_TOLERANCE)


def _from_order(order: dict[str, Any]) -> Certificate:
    return _certificate(
        section(order, "certificate"),
        order_id=str(order.get("id", "")),
        status=str(order.get("status", "")),
        product=str(section(order, "product").get("name", "")),
    )


def _certificate(
    body: dict[str, Any], *, order_id: str, status: str | None, product: str = ""
) -> Certificate:
    return Certificate(
        provider="digicert",
        id=str(body.get("id") or ""),
        common_name=str(body.get("common_name", "")),
        reference=order_id,
        sans=names(
            [
                item.get("name", "") if isinstance(item, dict) else item
                for item in body.get("dns_names") or []
            ]
        ),
        serial=str(body.get("serial_number", "")),
        status=str(body.get("status", "")) if status is None else status,
        not_before=moment(body.get("valid_from")),
        not_after=moment(body.get("valid_till")),
        attributes={"order_id": order_id, **({"product": product} if product else {})},
    )


def _number(value: str) -> str:
    if not value.isascii() or not value.isdigit():
        raise InputError(f"digicert: {value!r} is not a number")
    return value

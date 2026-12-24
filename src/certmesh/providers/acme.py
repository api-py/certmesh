"""ACME authorities such as Let's Encrypt (RFC 8555).

An order lives at the authority under its own address. Every step can be
repeated after a crash, because :func:`poll` reads the state of the order and
does whatever is due next.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from certmesh.aws import AwsCall
from certmesh.config import AcmeSection
from certmesh.crypto import all_names, generate_key, key_from_pem, key_to_pem, load_csr
from certmesh.errors import (
    CertmeshError,
    ConfigurationError,
    ConflictError,
    DeliveryError,
    NotFoundError,
    OutcomeUnknownError,
    RejectedError,
)
from certmesh.files import make_directory
from certmesh.models import IssueRequest, Provider, RevocationReason, Submission
from certmesh.state import Store
from certmesh.transport import Send, json_object

logger = logging.getLogger(__name__)

NONCE_ATTEMPTS = 10
PROOF_MODE = 0o644
PROOF_DIRECTORY_MODE = 0o755
REASONS: Mapping[RevocationReason, int] = {
    "unspecified": 0,
    "key_compromise": 1,
    "affiliation_changed": 3,
    "superseded": 4,
    "cessation_of_operation": 5,
}


@dataclass(frozen=True, slots=True)
class Challenge:
    """Publishes the proof of control over a name and takes it away again."""

    kind: str
    publish: Callable[[str, str, str], None]
    remove: Callable[[str, str, str], None]


def make_acme(send: Send, settings: AcmeSection, store: Store, challenge: Challenge) -> Provider:
    """Create the ACME provider. Its reference is the address of the order."""
    post = _signed_requests(send, settings, store)

    def submit(_csr_pem: str, request: IssueRequest) -> Submission:
        wanted = [
            {"type": "dns", "value": name} for name in all_names(request.common_name, request.sans)
        ]
        response = post("newOrder", {"identifiers": wanted})
        return Submission(response.headers["Location"], "pending")

    def poll(reference: str, csr_pem: str) -> Submission:
        order = json_object(post(reference, None))
        status = order.get("status")
        if status == "invalid":
            return Submission(reference, "rejected", message=_reason(order))
        if status == "pending":
            for address in order["authorizations"]:
                rejected = authorise(address)
                if rejected:
                    return Submission(reference, "rejected", message=rejected)
        elif status == "ready":
            der = load_csr(csr_pem).public_bytes(serialization.Encoding.DER)
            try:
                post(order["finalize"], {"csr": _b64(der)}, idempotent=False)
            except OutcomeUnknownError:  # the next look at the order tells
                logger.warning("acme: no answer to finalize", extra={"order": reference})
        elif status == "valid":
            for address in order["authorizations"]:
                clean(address)
            pem = post(order["certificate"], None).text
            return Submission(reference, "issued", str(order["certificate"]), pem)
        return Submission(reference, "pending", message=str(status))

    def authorise(address: str) -> str:
        """Do the next step for one name. Returns a reason when it failed for good."""
        body = json_object(post(address, None))
        name = body["identifier"]["value"]
        if body["status"] == "valid":
            return ""
        if body["status"] != "pending":
            clean(address)
            return f"{name}: {_reason(body)}"
        offered = _offer(body, challenge.kind)
        if offered is None:
            return f"{name}: the authority does not offer {challenge.kind}"
        if offered["status"] == "pending":
            proof = _proof(account_key(store), offered["token"])
            try:
                challenge.publish(name, offered["token"], proof)
            except NotFoundError as exc:  # about our own setup and not about the order
                raise ConfigurationError(f"acme: cannot publish the proof, {exc}") from exc
            logger.info("challenge published", extra={"host": name, "challenge": challenge.kind})
            post(offered["url"], {})
        return ""

    def clean(address: str) -> None:
        """Take the proof away. A leftover is harmless and must not block the certificate."""
        try:
            body = json_object(post(address, None))
            offered = _offer(body, challenge.kind)
            if offered:
                proof = _proof(account_key(store), offered["token"])
                challenge.remove(body["identifier"]["value"], offered["token"], proof)
        except CertmeshError as exc:
            logger.warning("challenge not removed", extra={"reason": str(exc)})

    def download(certificate_id: str) -> str:
        return post(certificate_id, None).text

    def revoke(certificate_id: str, reason: RevocationReason, _comment: str) -> None:
        body = download(certificate_id).split("-----")[2]
        encoded = _b64(base64.b64decode(body))
        try:
            post("revokeCert", {"certificate": encoded, "reason": REASONS[reason]})
        except RejectedError as exc:
            if "alreadyRevoked" not in str(exc):
                raise

    def check() -> None:
        if not settings.terms_accepted:
            raise ConfigurationError("acme.terms_accepted (CM_ACME_TERMS_ACCEPTED) must be true")
        send("GET", settings.directory_url)

    return Provider(
        name="acme",
        check=check,
        submit=submit,
        poll=poll,
        download=download,
        revoke=revoke,
        repeatable=True,  # an order that is never finalised simply expires
    )


def http_challenge(webroot: str) -> Challenge:
    """Serve the proof as a file below the document root of a web server."""
    if not webroot:
        raise ConfigurationError("acme.webroot (CM_ACME_WEBROOT) is required for http-01")
    base = Path(webroot) / ".well-known" / "acme-challenge"

    def path_of(token: str) -> Path:
        if not token.replace("-", "").replace("_", "").isalnum():
            raise RejectedError("acme: the authority sent a malformed token")
        return base / token

    def publish(_name: str, token: str, proof: str) -> None:
        path = path_of(token)
        make_directory(base, PROOF_DIRECTORY_MODE)  # the web server runs as another user
        try:
            path.write_text(proof, encoding="ascii")
            path.chmod(PROOF_MODE)
        except OSError as exc:
            raise DeliveryError(f"cannot write {path}: {exc.strerror}") from exc

    def remove(_name: str, token: str, _proof: str) -> None:
        path = path_of(token)
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            raise DeliveryError(f"cannot remove {path}: {exc.strerror}") from exc

    return Challenge("http-01", publish, remove)


def dns_challenge(
    call: AwsCall, zone_id: str, propagation_seconds: float, sleep: Callable[[float], None]
) -> Challenge:
    """Publish the proof as a TXT record in Route 53."""
    if not zone_id:
        raise ConfigurationError("acme.hosted_zone_id (CM_ACME_HOSTED_ZONE_ID) is required")

    def record_name(name: str) -> str:
        return f"_acme-challenge.{name}."

    def existing(name: str) -> list[dict[str, str]]:
        found = call(
            "list_resource_record_sets",
            HostedZoneId=zone_id,
            StartRecordName=record_name(name),
            StartRecordType="TXT",
            MaxItems="1",
        )["ResourceRecordSets"]
        return [
            value
            for entry in found
            if entry["Name"] == record_name(name) and entry["Type"] == "TXT"
            for value in entry["ResourceRecords"]
        ]

    def change(action: str, name: str, values: list[dict[str, str]]) -> None:
        call(
            "change_resource_record_sets",
            HostedZoneId=zone_id,
            ChangeBatch={
                "Changes": [
                    {
                        "Action": action,
                        "ResourceRecordSet": {
                            "Name": record_name(name),
                            "Type": "TXT",
                            "TTL": 60,
                            "ResourceRecords": values,
                        },
                    }
                ]
            },
        )

    def publish(name: str, _token: str, proof: str) -> None:
        # A name and its wildcard need two values in the same record.
        value = {"Value": f'"{_dns_value(proof)}"'}
        values = existing(name)
        if value not in values:
            change("UPSERT", name, [*values, value])
            sleep(propagation_seconds)

    def remove(name: str, _token: str, proof: str) -> None:
        value = {"Value": f'"{_dns_value(proof)}"'}
        values = existing(name)
        if value not in values:
            return
        remaining = [item for item in values if item != value]
        change("UPSERT" if remaining else "DELETE", name, remaining or values)

    return Challenge("dns-01", publish, remove)


def account_key(store: Store) -> ec.EllipticCurvePrivateKey:
    """Load the account key, or create and store it before its first use."""
    found = store.read("acme/account")
    if found is None:
        record = {"private_key_pem": key_to_pem(generate_key("ec-p256"))}
        try:
            store.write("acme/account", record, None)
        except ConflictError:
            return account_key(store)
    else:
        record = found[0]
    key = key_from_pem(record["private_key_pem"])
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ConfigurationError("acme: the stored account key is not an elliptic curve key")
    return key


def _signed_requests(
    send: Send, settings: AcmeSection, store: Store
) -> Callable[..., requests.Response]:
    """Create the function that signs requests with the account key.

    Repeating a request is harmless, except for finalizing an order.
    """
    lock = threading.RLock()
    directory: dict[str, Any] = {}
    account: list[tuple[ec.EllipticCurvePrivateKey, str]] = []

    def address_of(target: str) -> str:
        with lock:
            if not directory:
                directory.update(json_object(send("GET", settings.directory_url)))
        return target if "://" in target else str(directory[target])

    def exchange(
        target: str,
        payload: dict[str, Any] | None,
        key: ec.EllipticCurvePrivateKey,
        identity: Mapping[str, Any],
        *,
        idempotent: bool = True,
    ) -> requests.Response:
        address = address_of(target)
        for attempt in range(1, NONCE_ATTEMPTS + 1):
            nonce = send("HEAD", address_of("newNonce")).headers["Replay-Nonce"]
            body = _jws(key, {**identity, "nonce": nonce, "url": address}, payload)
            try:
                return send(
                    "POST",
                    address,
                    data=body,
                    headers={"Content-Type": "application/jose+json"},
                    idempotent=idempotent,
                )
            except RejectedError as exc:
                if "badNonce" not in str(exc) or attempt == NONCE_ATTEMPTS:
                    raise
        raise AssertionError("unreachable")

    def registered() -> tuple[ec.EllipticCurvePrivateKey, str]:
        with lock:
            if not account:
                if not settings.terms_accepted:
                    raise ConfigurationError(
                        "acme.terms_accepted (CM_ACME_TERMS_ACCEPTED) must be true"
                    )
                key = account_key(store)
                contact = (
                    {"contact": [f"mailto:{settings.contact_email}"]}
                    if settings.contact_email
                    else {}
                )
                # Registering a known key returns the existing account.
                response = exchange(
                    "newAccount",
                    {"termsOfServiceAgreed": True, **contact},
                    key,
                    {"jwk": _jwk(key)},
                )
                account.append((key, response.headers["Location"]))
            return account[0]

    def post(
        target: str, payload: dict[str, Any] | None, *, idempotent: bool = True
    ) -> requests.Response:
        key, address = registered()
        try:
            return exchange(target, payload, key, {"kid": address}, idempotent=idempotent)
        except NotFoundError as exc:
            raise NotFoundError(f"acme: the order no longer exists, {exc}") from exc

    return post


def _offer(authorisation: dict[str, Any], kind: str) -> dict[str, Any] | None:
    return next((item for item in authorisation["challenges"] if item["type"] == kind), None)


def _reason(body: dict[str, Any]) -> str:
    problems = [body.get("error"), *(item.get("error") for item in body.get("challenges", []))]
    details = [str(problem.get("detail", "")) for problem in problems if problem]
    return "; ".join(details) or f"the authority reports {body.get('status')}"


def _jws(
    key: ec.EllipticCurvePrivateKey, header: Mapping[str, Any], payload: dict[str, Any] | None
) -> str:
    protected = _b64(json.dumps({"alg": "ES256", **header}).encode())
    body = "" if payload is None else _b64(json.dumps(payload).encode())
    signature = key.sign(f"{protected}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return json.dumps({"protected": protected, "payload": body, "signature": _b64(raw)})


def _jwk(key: ec.EllipticCurvePrivateKey) -> dict[str, str]:
    point = key.public_key().public_numbers()
    return {
        "crv": "P-256",
        "kty": "EC",
        "x": _b64(point.x.to_bytes(32, "big")),
        "y": _b64(point.y.to_bytes(32, "big")),
    }


def _proof(key: ec.EllipticCurvePrivateKey, token: str) -> str:
    canonical = json.dumps(_jwk(key), sort_keys=True, separators=(",", ":")).encode()
    return f"{token}.{_b64(hashlib.sha256(canonical).digest())}"


def _dns_value(proof: str) -> str:
    return _b64(hashlib.sha256(proof.encode()).digest())


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

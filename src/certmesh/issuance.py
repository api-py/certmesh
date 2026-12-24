"""From a wish to a stored certificate, surviving a crash at any point.

A request is recorded, private key included, before the authority hears about
it. The record moves through three stages and disappears once the certificate
has been delivered:

``pending``    the key is stored, the authority may or may not know the request
``submitted``  the authority confirmed the request
``issued``     the certificate is stored next to its key and awaits delivery
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Literal

from certmesh.config import IssuanceSection
from certmesh.crypto import (
    build_csr,
    bundle_for_csr,
    csr_names,
    generate_key,
    key_to_pem,
    load_csr,
)
from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    ConflictError,
    NotFoundError,
    OutcomeUnknownError,
    RejectedError,
    StillPendingError,
    TransientError,
)
from certmesh.files import safe_name
from certmesh.models import Bundle, IssueRequest, Provider, Submission
from certmesh.resilience import Runtime, time_limit
from certmesh.state import Store

logger = logging.getLogger(__name__)

PENDING = "pending"
REQUESTS = "requests"
REFUSALS = (AuthenticationError, ConfigurationError, NotFoundError, RejectedError)

Stage = Literal["pending", "submitted", "issued", "rejected"]
Deliver = Callable[[str, Bundle], dict[str, str]]


@dataclass(frozen=True, slots=True)
class Request:
    """One recorded request. ``version`` belongs to the store, not to the content."""

    key: str
    provider: str
    name: str
    common_name: str
    sans: tuple[str, ...]
    csr_pem: str
    stage: Stage
    created_at: str
    updated_at: str
    busy_until: str
    private_key_pem: str = field(default="", repr=False)
    renewal_of: str = ""
    reference: str = ""
    certificate_id: str = ""
    certificate_pem: str = ""
    message: str = ""
    renewal_reference: str = ""
    version: str = field(default="", compare=False)


@dataclass(frozen=True, slots=True)
class Issued:
    """The result of a finished request."""

    name: str
    provider: str
    certificate_id: str
    reference: str
    bundle: Bundle
    locations: dict[str, str]


@dataclass(frozen=True, slots=True)
class Desk:
    """What issuing needs: a record store, the clock and the defaults."""

    store: Store
    runtime: Runtime
    settings: IssuanceSection


def pending_key(provider: str, name: str) -> str:
    """Key of the only open request a provider can have for a name."""
    return f"{PENDING}/{provider}.{safe_name(name)}"


def prepare(
    desk: Desk, provider: Provider, wanted: IssueRequest, *, csr_pem: str = "", key: str = ""
) -> Request:
    """Record a request, or return the one that is already open under this key.

    Without ``csr_pem`` a private key is created and stored with the request.
    """
    if provider.submit is None:
        raise ConfigurationError(f"{provider.name} does not sign requests")
    if csr_pem:
        common_name, sans = csr_names(load_csr(csr_pem))
        wanted = replace(wanted, common_name=common_name, sans=sans)
    name = safe_name(wanted.name or wanted.common_name)
    record_key = key or pending_key(provider.name, name)
    existing = load(desk.store, record_key)
    if existing:
        return _same_request(existing, wanted, csr_pem)
    private_key_pem = ""
    if not csr_pem:
        private_key = generate_key(desk.settings.key_type)
        private_key_pem = key_to_pem(private_key)
        csr_pem = build_csr(private_key, wanted.common_name, wanted.sans, desk.settings.subject)
    now = desk.runtime.now()
    request = Request(
        key=record_key,
        provider=provider.name,
        name=name,
        common_name=wanted.common_name,
        sans=wanted.sans,
        csr_pem=csr_pem,
        stage="pending",
        created_at=now.isoformat(),
        updated_at=now.isoformat(),
        busy_until="",
        private_key_pem=private_key_pem,
        renewal_of=wanted.renewal_of,
    )
    try:
        version = desk.store.write(record_key, _to_record(request), None)
    except ConflictError:
        winner = load(desk.store, record_key)  # recorded by somebody else just now
        if winner is None:
            raise
        # A signing request made here is of no use any more, the winner has its own.
        return _same_request(winner, wanted, "" if private_key_pem else csr_pem)
    return replace(request, version=version)


Refused = Callable[[Desk, Request, CertmeshError], None]


def forget(desk: Desk, request: Request, _reason: CertmeshError) -> None:
    """Forget a refused request, so that a later one starts afresh."""
    discard(desk.store, request)


def advance(
    desk: Desk, provider: Provider, request: Request, *, refused: Refused = forget
) -> Request:
    """Take the next step of a request and record the result.

    ``refused`` decides what remains of a request that never reached the authority.
    """
    if request.stage == "pending":
        return _submit(desk, provider, request, refused)
    if request.stage == "submitted":
        return _record_answer(desk, request, _look(desk, provider, request))
    return request


def _look(desk: Desk, provider: Provider, request: Request) -> Submission:
    """Ask for the state. A request the authority no longer knows will never be issued."""
    assert provider.poll is not None
    try:
        return provider.poll(request.reference, request.csr_pem)
    except NotFoundError as exc:
        age = desk.runtime.now() - datetime.fromisoformat(request.updated_at)
        patience = max(provider.settle_seconds, desk.settings.poll_interval_seconds)
        if age <= timedelta(seconds=patience):  # it may not be visible yet
            raise TransientError(f"{provider.name}: not visible yet, {exc}") from exc
        return Submission(request.reference, "rejected", message=f"no longer known, {exc}")


def complete(
    desk: Desk,
    provider: Provider,
    request: Request,
    deliver: Deliver,
    *,
    max_wait_seconds: float | None = None,
) -> Issued:
    """Drive a request to the end: issued, verified, delivered and forgotten."""
    wait = desk.settings.max_wait_seconds if max_wait_seconds is None else max_wait_seconds
    deadline = desk.runtime.monotonic() + wait
    while request.stage in {"pending", "submitted"}:
        fresh = request.stage == "pending"
        try:
            request = advance(desk, provider, request)
        except (TransientError, OutcomeUnknownError) as exc:
            if fresh:
                raise
            # The authority has the request. A failed look must not end the wait.
            logger.warning("poll failed", extra={"request": request.key, "reason": str(exc)})
        if request.stage != "submitted":
            continue
        pause = desk.settings.poll_interval_seconds
        if desk.runtime.monotonic() + pause > deadline:
            raise StillPendingError(
                f"{provider.name} has not issued {request.common_name} yet. The request is "
                'recorded, "certmesh resume" continues it.'
            )
        desk.runtime.sleep(pause)
    if request.stage == "rejected":
        discard(desk.store, request)
        raise RejectedError(f"{provider.name} rejected {request.common_name}: {request.message}")
    bundle = bundle_of(request)
    locations = deliver(request.name, bundle)
    logger.info(
        "certificate delivered",
        extra={
            "certificate": request.name,
            "provider": provider.name,
            "serial": bundle.serial,
            "not_after": bundle.not_after.isoformat(),
        },
    )
    return Issued(
        name=request.name,
        provider=provider.name,
        certificate_id=request.certificate_id or request.reference,
        reference=request.renewal_reference or request.reference,
        bundle=bundle,
        locations=locations,
    )


def bundle_of(request: Request) -> Bundle:
    """The verified certificate of an issued request."""
    return bundle_for_csr(request.certificate_pem, request.csr_pem, request.private_key_pem)


def load(store: Store, key: str) -> Request | None:
    """Read a recorded request."""
    found = store.read(key)
    if found is None:
        return None
    content: dict[str, Any] = {**found[0], "sans": tuple(found[0]["sans"])}
    return Request(**content, version=found[1])


def open_requests(store: Store, prefix: str = PENDING) -> list[Request]:
    """Every recorded request below ``prefix``."""
    found = (load(store, key) for key in store.keys(prefix))
    return [request for request in found if request is not None]


def discard(store: Store, request: Request) -> None:
    """Forget a request together with its private key."""
    store.delete(request.key)


def _submit(desk: Desk, provider: Provider, request: Request, refused: Refused) -> Request:
    assert provider.submit is not None
    now = desk.runtime.now()
    uncertain = bool(request.busy_until)
    if uncertain and datetime.fromisoformat(request.busy_until) > now:
        raise ConflictError(
            f"the request for {request.common_name} may still be under way, "
            f"it can be continued after {request.busy_until}"
        )
    wanted = IssueRequest(
        request.common_name,
        request.sans,
        request.name,
        request.renewal_of,
        datetime.fromisoformat(request.created_at),
    )
    # Everything below ends before ``busy_until``, so nobody else starts too early.
    end = desk.runtime.monotonic() + provider.submit_seconds
    until = now + timedelta(seconds=provider.settle_seconds)
    # Whoever writes this first may talk to the authority. Everybody else gets a conflict.
    claimed = save(desk, request, busy_until=until.isoformat())
    if uncertain and not provider.repeatable:
        if provider.find is None:
            raise OutcomeUnknownError(f"{provider.name} cannot look up {request.common_name}")
        with time_limit(end):
            reference = provider.find(request.csr_pem, wanted)
        if reference:
            logger.info("request found", extra={"request": request.key, "reference": reference})
            return save(desk, claimed, stage="submitted", reference=reference)
    try:
        with time_limit(end):
            answer = provider.submit(request.csr_pem, wanted)
    except OutcomeUnknownError:
        raise
    except TransientError as exc:
        if exc.not_processed:
            refused(desk, claimed, exc)
        raise
    except REFUSALS as exc:
        refused(desk, claimed, exc)
        raise
    return _record_answer(desk, claimed, answer)


def _record_answer(desk: Desk, request: Request, answer: Submission) -> Request:
    known = {
        "reference": answer.reference,
        "certificate_id": answer.certificate_id or request.certificate_id,
        "message": answer.message,
        "renewal_reference": answer.renewal_reference,
    }
    if answer.state == "issued":
        bundle_for_csr(answer.pem, request.csr_pem, request.private_key_pem)
        return save(desk, request, stage="issued", certificate_pem=answer.pem, **known)
    stage: Stage = "rejected" if answer.state == "rejected" else "submitted"
    if stage == request.stage and all(
        getattr(request, key) == item for key, item in known.items()
    ):
        return request
    return save(desk, request, stage=stage, **known)


def save(desk: Desk, request: Request, **changes: Any) -> Request:
    """Write a changed request. Fails when somebody else changed it meanwhile."""
    changed = replace(request, updated_at=desk.runtime.now().isoformat(), **changes)
    version = desk.store.write(request.key, _to_record(changed), request.version)
    return replace(changed, version=version)


def _to_record(request: Request) -> dict[str, Any]:
    record = asdict(request)
    del record["version"]
    return {**record, "sans": list(request.sans)}


def _same_request(existing: Request, wanted: IssueRequest, csr_pem: str) -> Request:
    same_names = {existing.common_name, *existing.sans} == {wanted.common_name, *wanted.sans}
    if not same_names or (csr_pem and csr_pem != existing.csr_pem):
        raise ConflictError(
            f"another request named {existing.name} is open for {existing.provider}. "
            'Finish it with "certmesh resume" or drop it with "certmesh abandon".'
        )
    logger.info("continuing an open request", extra={"request": existing.key})
    return existing


def explain(error: Exception) -> str:
    """One line for reports."""
    return f"{type(error).__name__}: {error}"

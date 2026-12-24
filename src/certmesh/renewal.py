"""The renewal run: find what is due, renew it once, report everything."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Literal

from certmesh.app import App
from certmesh.config import RenewalSection
from certmesh.errors import CertmeshError, ConfigurationError, ConflictError, StillPendingError
from certmesh.files import safe_name
from certmesh.issuance import (
    REQUESTS,
    Issued,
    Request,
    complete,
    discard,
    explain,
    open_requests,
    pending_key,
    prepare,
)
from certmesh.models import CertificateQuery, IssueRequest
from certmesh.state import Store, lease

logger = logging.getLogger(__name__)

INVENTORY = "inventory"
Outcome = Literal["renewed", "due", "valid", "pending", "deferred", "failed"]


@dataclass(frozen=True, slots=True)
class Managed:
    """A certificate this installation looks after."""

    name: str
    provider: str
    common_name: str
    sans: tuple[str, ...]
    certificate_id: str
    reference: str
    not_before: datetime
    not_after: datetime
    failed_at: datetime | None = None
    failure: str = ""


@dataclass(frozen=True, slots=True)
class ReportItem:
    """What happened to one certificate."""

    name: str
    provider: str
    outcome: Outcome
    not_after: datetime | None = None
    message: str = ""


@dataclass(frozen=True, slots=True)
class Report:
    """The result of a run."""

    started_at: datetime
    finished_at: datetime
    items: tuple[ReportItem, ...]

    def count(self, outcome: Outcome) -> int:
        """Number of certificates with this outcome."""
        return sum(item.outcome == outcome for item in self.items)


def inventory(store: Store) -> list[Managed]:
    """Every certificate this installation looks after."""
    found = (store.read(key) for key in store.keys(INVENTORY))
    return [_from_record(record[0]) for record in found if record]


def remember(store: Store, issued: Issued) -> None:
    """Record a delivered certificate, so that it gets renewed."""
    _write(
        store,
        Managed(
            name=issued.name,
            provider=issued.provider,
            common_name=issued.bundle.common_name or issued.bundle.sans[0],
            sans=issued.bundle.sans,
            certificate_id=issued.certificate_id,
            reference=issued.reference,
            not_before=issued.bundle.not_before,
            not_after=issued.bundle.not_after,
        ),
    )


def forget(store: Store, name: str) -> None:
    """Stop looking after a certificate. The certificate itself stays valid."""
    store.delete(f"{INVENTORY}/{safe_name(name)}")


def issue(app: App, provider_name: str, wanted: IssueRequest, *, csr_pem: str = "") -> Issued:
    """Issue one certificate, deliver it and take it into the inventory."""
    for destination in app.destinations():
        destination.check()
    provider = app.provider(provider_name)
    return finish(app, prepare(app.desk(), provider, wanted, csr_pem=csr_pem))


def finish(app: App, request: Request, *, max_wait_seconds: float | None = None) -> Issued:
    """Continue a recorded request to the end. The record goes last."""
    desk = app.desk()
    issued = complete(
        desk,
        app.provider(request.provider),
        request,
        app.deliver,
        max_wait_seconds=max_wait_seconds,
    )
    if request.private_key_pem:  # without the key certmesh cannot renew it
        remember(desk.store, issued)
    discard(desk.store, request)
    return issued


def is_due(settings: RenewalSection, item: Managed, now: datetime) -> bool:
    """Whether so little of the lifetime remains that it is time to renew."""
    remaining = item.not_after - now
    if settings.before_expiry_days is not None:
        return remaining <= timedelta(days=settings.before_expiry_days)
    return remaining <= (item.not_after - item.not_before) * settings.remaining_fraction


def renew(
    app: App, *, dry_run: bool = False, only: Iterable[str] = (), force: bool = False
) -> Report:
    """Renew everything that is due.

    Open requests are finished first. One failure never stops the others.
    ``only`` limits the run to these names and ``force`` ignores the dates.
    """
    store = app.store()
    started = app.runtime.now()
    names = frozenset(map(safe_name, only))
    if dry_run:
        items = tuple(_plan(app, store, names, force, started))
        return Report(started, app.runtime.now(), items)
    for destination in app.destinations():
        destination.check()
    settings = app.settings.renewal
    deadline = app.runtime.monotonic() + settings.run_deadline_seconds
    # The lease outlives the deadline, so nothing overlaps with the next run.
    with lease(store, app.runtime.now, settings.run_deadline_seconds * 1.1):
        items = tuple(_run(app, store, names, force, started, deadline))
        _forget_old_requests(app, store, started)
    return Report(started, app.runtime.now(), items)


def _run(
    app: App, store: Store, names: frozenset[str], force: bool, now: datetime, deadline: float
) -> Iterator[ReportItem]:
    open_keys: set[str] = set()
    for request in open_requests(store):
        if names and request.name not in names:
            continue
        open_keys.add(request.key)
        yield _attempt(app, store, request, None, deadline)
    renewed = 0
    for planned, item in _candidates(app, store, names, force, now):
        if item and pending_key(item.provider, item.name) in open_keys:
            continue  # already reported
        if planned.outcome != "due" or item is None:
            yield planned
        elif renewed >= app.settings.renewal.max_per_run:
            yield _outcome(item, "due", "the limit of this run is reached")
        else:
            renewed += 1
            yield _attempt(app, store, None, item, deadline)


def _attempt(
    app: App, store: Store, request: Request | None, item: Managed | None, deadline: float
) -> ReportItem:
    subject = request or item
    assert subject is not None
    remaining = deadline - app.runtime.monotonic()
    if remaining <= 0:
        return ReportItem(subject.name, subject.provider, "pending", message="out of time")
    try:
        if request is None:
            assert item is not None
            wanted = IssueRequest(item.common_name, item.sans, item.name, item.reference)
            request = prepare(app.desk(), app.provider(item.provider), wanted)
        wait = min(app.settings.issuance.max_wait_seconds, remaining)
        issued = finish(app, request, max_wait_seconds=wait)
    except (StillPendingError, ConflictError) as exc:
        return ReportItem(subject.name, subject.provider, "pending", message=str(exc))
    except CertmeshError as exc:
        logger.exception(
            "renewal failed", extra={"certificate": subject.name, "provider": subject.provider}
        )
        if item:
            _write(store, _with_failure(item, app.runtime.now(), explain(exc)))
        return ReportItem(
            subject.name,
            subject.provider,
            "failed",
            getattr(subject, "not_after", None),
            explain(exc),
        )
    return ReportItem(issued.name, issued.provider, "renewed", issued.bundle.not_after)


def _plan(
    app: App, store: Store, names: frozenset[str], force: bool, now: datetime
) -> Iterator[ReportItem]:
    for request in open_requests(store):
        if not names or request.name in names:
            yield ReportItem(request.name, request.provider, "pending", message=request.stage)
    yield from (planned for planned, _ in _candidates(app, store, names, force, now))


def _candidates(
    app: App, store: Store, names: frozenset[str], force: bool, now: datetime
) -> Iterator[tuple[ReportItem, Managed | None]]:
    settings = app.settings.renewal
    managed = {item.name: item for item in inventory(store)}
    missing = names - managed.keys()
    if missing and settings.scope == "managed":
        raise ConfigurationError(f"not in the inventory: {', '.join(sorted(missing))}")
    selected = [item for item in managed.values() if not names or item.name in names]
    if settings.scope == "discovered":
        found, problems = _discover(app, set(managed))
        yield from ((problem, None) for problem in problems)
        selected += [item for item in found if not names or item.name in names]
    for item in sorted(selected, key=lambda entry: entry.not_after):
        retry_at = (item.failed_at or datetime.min.replace(tzinfo=UTC)) + timedelta(
            seconds=settings.retry_after_seconds
        )
        if not force and not is_due(settings, item, now):
            yield _outcome(item, "valid"), item
        elif not force and item.failed_at and now < retry_at:
            yield _outcome(item, "deferred", item.failure), item
        else:
            yield _outcome(item, "due"), item


def _discover(app: App, known: set[str]) -> tuple[list[Managed], list[ReportItem]]:
    """Certificates the providers list, the newest one per name."""
    newest: dict[str, Managed] = {}
    problems: list[ReportItem] = []
    for name in app.providers:
        provider = app.provider(name)
        if provider.submit is None:
            continue  # AWS renews the certificates it manages by itself
        if provider.list_certificates is None:
            problems.append(ReportItem("*", name, "failed", message="cannot list certificates"))
            continue
        try:
            for found in provider.list_certificates(CertificateQuery()):
                detail = found
                if provider.describe and not (found.not_before and found.not_after):
                    detail = provider.describe(found.id)
                if not detail.not_before or not detail.not_after:
                    problems.append(
                        ReportItem(found.common_name, name, "failed", message="unknown lifetime")
                    )
                    continue
                key = safe_name(detail.common_name or detail.id)
                current = newest.get(key)
                if key in known or detail.status in {"revoked", "expired", "canceled"}:
                    continue
                if current is None or detail.not_after > current.not_after:
                    newest[key] = Managed(
                        name=key,
                        provider=name,
                        common_name=detail.common_name,
                        sans=detail.sans or found.sans,
                        certificate_id=detail.id,
                        reference=detail.reference,
                        not_before=detail.not_before,
                        not_after=detail.not_after,
                    )
        except CertmeshError as exc:
            logger.exception("discovery failed", extra={"provider": name})
            problems.append(ReportItem("*", name, "failed", message=explain(exc)))
    return list(newest.values()), problems


def _forget_old_requests(app: App, store: Store, now: datetime) -> None:
    oldest = now - timedelta(days=app.settings.state.request_retention_days)
    for request in open_requests(store, REQUESTS):
        finished = request.stage in {"issued", "rejected"}
        if finished and datetime.fromisoformat(request.updated_at) < oldest:
            discard(store, request)


def _outcome(item: Managed, outcome: Outcome, message: str = "") -> ReportItem:
    return ReportItem(item.name, item.provider, outcome, item.not_after, message)


def _with_failure(item: Managed, when: datetime, failure: str) -> Managed:
    return replace(item, failed_at=when, failure=failure)


def _write(store: Store, item: Managed) -> None:
    key = f"{INVENTORY}/{item.name}"
    record = {
        field: value.isoformat() if isinstance(value, datetime) else value
        for field, value in asdict(item).items()
    }
    current = store.read(key)
    store.write(key, record, current[1] if current else None)


def _from_record(record: dict[str, object]) -> Managed:
    dates = {
        field: datetime.fromisoformat(str(record[field])) if record.get(field) else None
        for field in ("not_before", "not_after", "failed_at")
    }
    return Managed(**{**record, **dates, "sans": tuple(record["sans"])})  # type: ignore[arg-type]

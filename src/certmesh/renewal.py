"""The renewal run: find what is due, renew it once, report everything."""

from __future__ import annotations

import logging
import math
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, fields, replace
from datetime import UTC, datetime, timedelta
from itertools import zip_longest
from typing import Any
from uuid import uuid4

from certmesh import acm_exports, audit, history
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
    load,
    open_requests,
    pending_key,
    prepare,
)
from certmesh.models import CertificateQuery, IssueRequest, Provider
from certmesh.report import Outcome, Report, ReportItem
from certmesh.resilience import time_limit
from certmesh.state import LEASE_KEY, Store, lease

logger = logging.getLogger(__name__)

INVENTORY = "inventory"
LONGEST_WINDOW = 2 / 3
DISCOVERY_SHARE = 0.25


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


def inventory(store: Store) -> list[Managed]:
    """Every certificate this installation looks after."""
    return _read_inventory(store)[0]


def _read_inventory(store: Store) -> tuple[list[Managed], list[ReportItem]]:
    """The inventory, and a failure for each record that cannot be read."""
    items, damaged = [], []
    for key in store.keys(INVENTORY):
        record = store.read(key)
        if record is None:
            continue
        try:
            items.append(_from_record(record[0]))
        except (KeyError, TypeError, ValueError):
            logger.error("inventory record is damaged", extra={"record": key})
            name = key.removeprefix(f"{INVENTORY}/")
            damaged.append(ReportItem(name, "", "failed", message="its record is damaged"))
    return items, damaged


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
    try:
        discard(desk.store, request)
    except CertmeshError as exc:  # the certificate is in place, the next run cleans up
        logger.warning("request not removed", extra={"request": request.key, "reason": str(exc)})
    return issued


def is_due(settings: RenewalSection, item: Managed, now: datetime) -> bool:
    """Whether so little of the lifetime remains that it is time to renew."""
    return item.not_after - now <= _window(settings, item)


def due_from(settings: RenewalSection, item: Managed) -> datetime:
    """When the renewal of a certificate begins."""
    return item.not_after - _window(settings, item)


def _window(settings: RenewalSection, item: Managed) -> timedelta:
    """The last part of the lifetime, in which a certificate is renewed."""
    lifetime = item.not_after - item.not_before
    if settings.before_expiry_days is None:
        return lifetime * settings.remaining_fraction
    return min(timedelta(days=settings.before_expiry_days), lifetime * LONGEST_WINDOW)


@dataclass(frozen=True, slots=True)
class Selection:
    """What a run looks at. Nothing given means everything."""

    names: frozenset[str] = frozenset()
    providers: frozenset[str] = frozenset()
    force: bool = False

    def wants(self, name: str, provider: str) -> bool:
        """Whether this certificate belongs to the run."""
        return (not self.names or name in self.names) and self.asks(provider)

    def asks(self, provider: str) -> bool:
        """Whether the run may talk to this provider."""
        return not self.providers or provider in self.providers


def renew(
    app: App,
    *,
    dry_run: bool = False,
    only: Iterable[str] = (),
    providers: Iterable[str] = (),
    force: bool = False,
    run: str = "",
) -> Report:
    """Renew everything that is due.

    Open requests come first. Neither a failure nor a slow order stops the others.
    ``only`` limits the run to these names, ``providers`` to these authorities, and
    ``force`` ignores the dates. Runs for different providers may overlap. A ``run``
    identifier continues a run that is already in the history.
    """
    chosen = Selection(frozenset(map(safe_name, only)), frozenset(providers), force)
    for name in sorted(chosen.providers):
        app.provider(name)  # refuses one that is not enabled
    store = app.store()
    entry = new_run(app, chosen, run or uuid4().hex, dry_run=dry_run)
    recorded = bool(run) or not dry_run
    ended: history.Run = replace(entry, state="interrupted", message="stopped")
    with audit.acting(audit.in_run(entry.id)):
        audit.record("renewal_started", **_described(entry))
        try:
            report = replace(_renew(app, store, chosen, dry_run=dry_run), run=entry.id)
            ended = history.with_report(entry, report)
            _tell_items(report)
            return report
        except Exception as exc:
            ended = replace(entry, state="failed", message=explain(exc))
            raise
        finally:
            if ended.state != "finished":
                ended = replace(ended, finished_at=app.runtime.now().isoformat())
            _tell(ended)
            if recorded:
                history.close(store, ended, app.settings.renewal.history_runs)


def new_run(app: App, chosen: Selection, identifier: str, *, dry_run: bool) -> history.Run:
    """The first entry of a run in the history, on behalf of the current actor."""
    actor, now = audit.current(), app.runtime.now()
    return history.Run(
        id=identifier,
        state="running",
        source=actor.source,
        user=actor.user,
        user_name=actor.user_name,
        started_at=now.isoformat(),
        ends_by=(now + timedelta(seconds=_longest(app))).isoformat(),
        providers=tuple(sorted(chosen.providers)),
        names=tuple(sorted(chosen.names)),
        force=chosen.force,
        dry_run=dry_run,
    )


def _described(entry: history.Run) -> dict[str, Any]:
    return {
        "providers": list(entry.providers),
        "certificates": list(entry.names),
        "force": entry.force,
        "dry_run": entry.dry_run,
    }


def _tell_items(report: Report) -> None:
    """One audit event for every certificate that was not simply valid."""
    for item in report.items:
        if item.outcome != "valid":
            audit.record(
                "renewal",
                failed=item.outcome == "failed",
                provider=item.provider,
                certificate=item.name,
                outcome=item.outcome,
                not_after=item.not_after.isoformat() if item.not_after else "",
                reason=item.message,
            )


def _tell(ended: history.Run) -> None:
    """One audit event for the end of the run."""
    audit.record(
        "renewal_finished",
        failed=ended.state != "finished" or bool(ended.counts.get("failed")),
        state=ended.state,
        counts=dict(ended.counts),
        reason=ended.message,
        **_described(ended),
    )


def _longest(app: App) -> float:
    """Seconds after which a run is certainly over.

    The last step may start right before the deadline. The lease outlives it as well.
    """
    last_step = 2 * max(
        app.settings.resilience.operation_deadline_seconds,
        app.settings.venafi.operation_deadline_seconds,
    )
    return app.settings.renewal.run_deadline_seconds + last_step


def _renew(app: App, store: Store, chosen: Selection, *, dry_run: bool) -> Report:
    started = app.runtime.now()
    limited_to = tuple(sorted(chosen.providers))
    if dry_run:
        items = tuple(_plan(app, store, chosen, started))
        return Report(started, app.runtime.now(), items, limited_to)
    for destination in app.destinations():
        destination.check()
    settings = app.settings.renewal
    deadline = app.runtime.monotonic() + settings.run_deadline_seconds
    with _leases(app, store, chosen, _longest(app)):
        items = tuple(_run(app, store, chosen, started, deadline))
        try:
            _forget_old_requests(app, store, started)
        except CertmeshError as exc:  # the report matters more
            logger.warning("old requests not removed", extra={"reason": str(exc)})
    return Report(started, app.runtime.now(), items, limited_to)


@contextmanager
def _leases(app: App, store: Store, chosen: Selection, seconds: float) -> Iterator[None]:
    """One lease per provider, so that a slow authority holds up only its own run."""
    known = {item.provider for item in inventory(store)}
    known |= {request.provider for request in open_requests(store)}
    wanted = [
        f"{LEASE_KEY}-{name}" for name in sorted(chosen.providers or known | {*app.providers})
    ]
    with ExitStack() as held:
        for key in wanted if chosen.providers else [LEASE_KEY, *wanted]:
            held.enter_context(lease(store, app.runtime.now, seconds, key))
        yield


@dataclass(frozen=True, slots=True)
class Job:
    """One certificate of a run: an open request, a due certificate, or both."""

    key: str
    name: str
    provider: str
    item: Managed | None


def _run(
    app: App, store: Store, chosen: Selection, now: datetime, deadline: float
) -> Iterator[ReportItem]:
    """Start everything first and wait afterwards, so that a slow order delays no other."""
    items, damaged = _read_inventory(store)
    yield from damaged
    managed = {pending_key(item.provider, item.name): item for item in items}
    # In a different order each time, so that nobody is always the last.
    looks = [
        Job(request.key, request.name, request.provider, managed.get(request.key))
        for request in sorted(open_requests(store), key=lambda _: app.runtime.random())
        if chosen.wants(request.name, request.provider)
    ]
    open_keys = {job.key for job in looks}
    until = app.runtime.monotonic() + app.settings.renewal.run_deadline_seconds * DISCOVERY_SHARE
    with time_limit(until):
        candidates = list(_candidates(app, items, chosen, now, {job.name for job in looks}))
    starts: list[tuple[Job, Managed]] = []
    for planned, item in candidates:
        if item and pending_key(item.provider, item.name) in open_keys:
            continue  # reported below
        if planned.outcome != "due" or item is None:
            yield _judge(app, item, planned)
        elif len(starts) >= app.settings.renewal.max_per_run:
            limited = _outcome(item, "due", "the limit of this run is reached")
            yield _judge(app, item, limited)
        else:
            key = pending_key(item.provider, item.name)
            starts.append((Job(key, item.name, item.provider, item), item))
    reports: dict[Job, ReportItem] = {}
    # In turn, and with time left to collect what was started, so that neither many open
    # requests nor many due certificates take the whole run.
    halfway = (app.runtime.monotonic() + deadline) / 2
    for start, look in zip_longest(starts, looks):
        if start:
            reports[start[0]] = _start(app, store, start[0], start[1], deadline)
        if look:
            reports[look] = _look(app, store, look, halfway)
    _wait(app, store, reports, deadline)
    yield from (_judge(app, job.item, report) for job, report in reports.items())
    yield from _exports(app, store, chosen, items, dry_run=False, deadline=deadline)


def _start(app: App, store: Store, job: Job, item: Managed, deadline: float) -> ReportItem:
    if app.runtime.monotonic() >= deadline:
        return _outcome(item, "failed", "out of time")  # it is due, so somebody has to know
    wanted = IssueRequest(item.common_name, item.sans, item.name, item.reference)
    return _step(app, store, job, lambda: prepare(app.desk(), app.provider(item.provider), wanted))


def _look(app: App, store: Store, job: Job, deadline: float) -> ReportItem:
    if app.runtime.monotonic() >= deadline:
        return _of(job, "pending", "out of time")
    return _step(app, store, job, lambda: load(store, job.key))


def _wait(app: App, store: Store, reports: dict[Job, ReportItem], deadline: float) -> None:
    """Look at the unfinished requests in turn until all are done or the time is up."""
    clock, settings = app.runtime, app.settings.issuance
    until = min(deadline, clock.monotonic() + settings.max_wait_seconds)
    while waiting := [job for job, report in reports.items() if report.outcome == "pending"]:
        if clock.monotonic() + settings.poll_interval_seconds > until:
            return
        clock.sleep(settings.poll_interval_seconds)
        for job in waiting:
            if clock.monotonic() < until:
                reports[job] = _look(app, store, job, until)


def _step(app: App, store: Store, job: Job, find: Callable[[], Request | None]) -> ReportItem:
    """Take one request as far as it goes without waiting. Never raises."""
    try:
        request = find()
        if request is None:
            return _of(job, "due", "another process finished this request")
        issued = finish(app, request, max_wait_seconds=0)
    except (StillPendingError, ConflictError) as exc:
        return _of(job, "pending", str(exc))
    except Exception as exc:  # whatever goes wrong here must not stop the others
        logger.exception(
            "renewal failed", extra={"certificate": job.name, "provider": job.provider}
        )
        if job.item:
            _note_failure(store, _with_failure(job.item, app.runtime.now(), explain(exc)))
        return _of(job, "failed", explain(exc))
    return ReportItem(issued.name, issued.provider, "renewed", issued.bundle.not_after)


def _note_failure(store: Store, item: Managed) -> None:
    """Remember a failure, unless the certificate was replaced in the meantime."""
    try:
        current = store.read(f"{INVENTORY}/{item.name}")
        if current is None or current[0].get("reference") == item.reference:
            _write(store, item)
    except CertmeshError as exc:
        logger.warning("failure not recorded", extra={"reason": str(exc)})


def _of(job: Job, outcome: Outcome, message: str) -> ReportItem:
    not_after = job.item.not_after if job.item else None
    return ReportItem(job.name, job.provider, outcome, not_after, message)


def _judge(app: App, item: Managed | None, report: ReportItem) -> ReportItem:
    """Raise the alarm while there is still time.

    Half of the window for the renewal is over, and the certificate is not renewed.
    """
    if item is None or report.outcome not in {"due", "pending", "deferred"}:
        return report
    remaining = item.not_after - app.runtime.now()
    if remaining > _window(app.settings.renewal, item) / 2:
        return report
    left = f"{remaining.days} days left" if remaining > timedelta() else "expired"
    return replace(report, outcome="failed", message=f"{left}, {report.message or report.outcome}")


def _plan(app: App, store: Store, chosen: Selection, now: datetime) -> Iterator[ReportItem]:
    items, damaged = _read_inventory(store)
    yield from damaged
    waiting = [item for item in open_requests(store) if chosen.wants(item.name, item.provider)]
    for request in waiting:
        yield ReportItem(request.name, request.provider, "pending", message=request.stage)
    open_names = {request.name for request in waiting}
    yield from (planned for planned, _ in _candidates(app, items, chosen, now, open_names))
    yield from _exports(app, store, chosen, items, dry_run=True, deadline=math.inf)


def _exports(
    app: App,
    store: Store,
    chosen: Selection,
    items: list[Managed],
    *,
    dry_run: bool,
    deadline: float,
) -> Iterator[ReportItem]:
    """The certificates that AWS renews and certmesh only passes on."""
    if not acm_exports.is_active(app) or not chosen.asks("acm"):
        return
    try:
        found, problems = acm_exports.selected(app)
    except CertmeshError as exc:
        logger.exception("listing failed", extra={"provider": "acm"})
        yield ReportItem("*", "acm", "failed", message=explain(exc))
        return
    yield from (item for item in problems if chosen.wants(item.name, "acm"))
    wanted = [item for item in found if chosen.wants(safe_name(item.common_name), "acm")]
    taken = frozenset(item.name for item in items)
    yield from acm_exports.export_changed(
        app, store, wanted, taken, force=chosen.force, dry_run=dry_run, deadline=deadline
    )


def _candidates(
    app: App,
    items: list[Managed],
    chosen: Selection,
    now: datetime,
    open_names: set[str],
) -> Iterator[tuple[ReportItem, Managed | None]]:
    settings = app.settings.renewal
    managed = {item.name: item for item in items}
    reachable = {item.name for item in items if chosen.asks(item.provider)}
    if acm_exports.is_active(app) and chosen.asks("acm"):
        reachable |= {safe_name(entry) for entry in app.settings.acm.export if entry != "*"}
        # With everything selected, only the listing knows the names.
        reachable |= chosen.names if "*" in app.settings.acm.export else set()
    missing = chosen.names - reachable - open_names
    if missing and settings.scope == "managed":
        raise ConfigurationError(f"not in the inventory: {', '.join(sorted(missing))}")
    selected = [item for item in managed.values() if chosen.wants(item.name, item.provider)]
    if settings.scope == "discovered":
        found, problems = _discover(app, items, chosen)
        yield from ((problem, None) for problem in problems)
        selected += [item for item in found if chosen.wants(item.name, item.provider)]
    never = datetime.min.replace(tzinfo=UTC)
    # Failed ones queue behind the others, so that they never use up the limit of a run.
    for item in sorted(selected, key=lambda entry: (entry.failed_at or never, entry.not_after)):
        retry_at = (item.failed_at or never) + timedelta(seconds=settings.retry_after_seconds)
        if not chosen.force and not is_due(settings, item, now):
            yield _outcome(item, "valid"), item
        elif not chosen.force and item.failed_at and now < retry_at:
            yield _outcome(item, "deferred", item.failure), item
        else:
            yield _outcome(item, "due"), item


def _discover(
    app: App, managed: list[Managed], chosen: Selection
) -> tuple[list[Managed], list[ReportItem]]:
    """Certificates the providers list and nobody manages yet, the newest one per name."""
    found: list[Managed] = []
    problems: list[ReportItem] = []
    known = {item.name for item in managed}
    known_ids = {(item.provider, item.certificate_id) for item in managed}
    for name in filter(chosen.asks, app.providers):
        try:
            newest, unclear = _newest(name, app.provider(name))
        except CertmeshError as exc:
            # An incomplete list could make an old certificate look like the newest one.
            logger.exception("discovery failed", extra={"provider": name})
            problems.append(ReportItem("*", name, "failed", message=explain(exc)))
            continue
        problems += unclear
        fresh = [
            item
            for item in newest
            if item.name not in known and (name, item.certificate_id) not in known_ids
        ]
        found += fresh
        known |= {item.name for item in fresh}
    return found, problems


def _newest(name: str, provider: Provider) -> tuple[list[Managed], list[ReportItem]]:
    newest: dict[str, Managed] = {}
    problems: list[ReportItem] = []
    if provider.submit is None:
        return [], []  # AWS renews the certificates it manages by itself
    if provider.list_certificates is None:
        return [], [ReportItem("*", name, "failed", message="cannot list certificates")]
    for listed in provider.list_certificates(CertificateQuery()):
        detail = listed
        if provider.describe and not (listed.not_before and listed.not_after):
            detail = provider.describe(listed.id)
        if not detail.not_before or not detail.not_after:
            problems.append(
                ReportItem(listed.common_name, name, "failed", message="unknown lifetime")
            )
            continue
        key = safe_name(detail.common_name or detail.id)
        current = newest.get(key)
        if detail.status in {"revoked", "expired", "canceled"}:
            continue
        if current is None or detail.not_after > current.not_after:
            newest[key] = Managed(
                name=key,
                provider=name,
                common_name=detail.common_name,
                sans=detail.sans or listed.sans,
                certificate_id=detail.id,
                reference=detail.reference,
                not_before=detail.not_before,
                not_after=detail.not_after,
            )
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
    names = {field.name for field in fields(Managed)}  # a newer version may have written more
    kept = {name: value for name, value in record.items() if name in names}
    item = Managed(**{**kept, **dates, "sans": tuple(record["sans"])})  # type: ignore[arg-type]
    if not item.not_before or not item.not_after:
        raise ValueError("a date is missing")
    return item

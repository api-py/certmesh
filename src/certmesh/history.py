"""The recorded renewal runs. They live in the state store, so every process sees them."""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime
from typing import Any, Literal

from certmesh import audit
from certmesh.errors import CertmeshError, NotFoundError
from certmesh.report import Report
from certmesh.state import Store

logger = logging.getLogger(__name__)

RUNS = "runs"
# Keeps a record below the 64 KiB that AWS Secrets Manager accepts.
MOST_ITEMS = 150
LONGEST_MESSAGE = 200

State = Literal["running", "finished", "failed", "interrupted"]


@dataclass(frozen=True, slots=True)
class Run:
    """One renewal run. ``items`` leaves out certificates that were simply valid."""

    id: str
    state: State
    source: str
    user: str
    user_name: str
    started_at: str
    ends_by: str
    providers: tuple[str, ...] = ()
    names: tuple[str, ...] = ()
    force: bool = False
    dry_run: bool = False
    finished_at: str = ""
    counts: Mapping[str, int] = field(default_factory=dict)
    items: tuple[Mapping[str, str], ...] = ()
    items_left_out: int = 0
    message: str = ""


def begin(store: Store, run: Run) -> None:
    """Record a new run. Raises a conflict when its identifier is taken."""
    store.write(f"{RUNS}/{run.id}", asdict(run), None)


def close(store: Store, run: Run, keep: int) -> None:
    """Record how a run ended. Never raises, because the certificates matter more."""
    key = f"{RUNS}/{run.id}"
    try:
        current = store.read(key)
        store.write(key, asdict(run), current[1] if current else None)
        for old in _all(store)[keep:]:
            if old.state != "running":
                store.delete(f"{RUNS}/{old.id}")
    except CertmeshError as exc:
        logger.warning("run not recorded", extra={"run": run.id, "reason": str(exc)})


def with_report(run: Run, report: Report) -> Run:
    """The run with its result."""
    noteworthy = [item for item in report.items if item.outcome != "valid"]
    # Problems first, so that they are never the ones left out.
    noteworthy.sort(key=lambda item: item.outcome != "failed")
    shown = tuple(
        {
            "name": item.name,
            "provider": item.provider,
            "outcome": item.outcome,
            "not_after": item.not_after.isoformat() if item.not_after else "",
            "message": audit.one_line(item.message)[:LONGEST_MESSAGE],
        }
        for item in noteworthy[:MOST_ITEMS]
    )
    return replace(
        run,
        state="finished",
        finished_at=report.finished_at.isoformat(),
        counts=dict(Counter(item.outcome for item in report.items)),
        items=shown,
        items_left_out=len(noteworthy) - len(shown),
    )


def runs(store: Store, now: datetime, *, provider: str = "", certificate: str = "") -> list[Run]:
    """Recorded runs, the latest first, optionally only what concerns one certificate."""
    found = [_settled(run, now) for run in _all(store)]
    if not provider and not certificate:
        return found
    chosen = []
    for run in found:
        items = tuple(
            item
            for item in run.items
            if provider in {"", item["provider"]} and certificate in {"", item["name"]}
        )
        if items:
            chosen.append(replace(run, items=items))
    return chosen


def find(store: Store, identifier: str, now: datetime) -> Run:
    """One recorded run."""
    record = store.read(f"{RUNS}/{identifier}")
    run = _from_record(record[0]) if record else None
    if run is None:
        raise NotFoundError("no such renewal run")
    return _settled(run, now)


def _settled(run: Run, now: datetime) -> Run:
    """A run that is over by its own limit and never reported back was killed."""
    if run.state == "running" and now > datetime.fromisoformat(run.ends_by):
        return replace(run, state="interrupted", message="the process ended before the run did")
    return run


def _all(store: Store) -> list[Run]:
    records = [store.read(key) for key in store.keys(RUNS)]
    found = [run for record in records if record and (run := _from_record(record[0]))]
    return sorted(found, key=lambda run: run.started_at, reverse=True)


def _from_record(record: dict[str, Any]) -> Run | None:
    known = {item.name for item in fields(Run)}  # a newer version may have written more
    kept = {name: value for name, value in record.items() if name in known}
    lists = {name: tuple(kept.get(name, ())) for name in ("providers", "names", "items")}
    try:
        return Run(**{**kept, **lists})
    except TypeError:
        logger.error("run record is damaged", extra={"run": str(record.get("id", ""))})
        return None

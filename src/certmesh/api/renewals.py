"""Renewal runs that the REST API starts."""

from __future__ import annotations

import hashlib
import logging
import math
import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from uuid import uuid4

from certmesh import audit, history
from certmesh.app import App
from certmesh.errors import CertmeshError, ConflictError, NotFoundError
from certmesh.issuance import explain
from certmesh.renewal import Selection, new_run, renew

logger = logging.getLogger(__name__)

STOP_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class Runner:
    """Starts renewal runs beside the requests, one at a time in this process."""

    start: Callable[[audit.Actor, Selection, str, bool], history.Run]
    stop: Callable[[], None]


def make_runner(app: App) -> Runner:
    """Create the runner. ``stop`` ends a run after its current step, so the lease is released."""
    stopping = threading.Event()
    busy = threading.Lock()
    threads: list[threading.Thread] = []

    def pause(seconds: float) -> None:
        """Sleep in short steps, so that a stop signal is noticed."""
        until = app.runtime.monotonic() + seconds
        while not stopping.is_set() and (left := until - app.runtime.monotonic()) > 0:
            app.runtime.sleep(min(left, 1.0))

    def monotonic() -> float:
        return math.inf if stopping.is_set() else app.runtime.monotonic()

    seconds = app.settings.api.renewal_deadline_seconds
    limited = app.settings.renewal.model_copy(update={"run_deadline_seconds": seconds})
    short = replace(
        app,
        settings=app.settings.model_copy(update={"renewal": limited}),
        runtime=replace(app.runtime, monotonic=monotonic, sleep=pause),
    )

    def work(actor: audit.Actor, chosen: Selection, identifier: str, dry_run: bool) -> None:
        try:
            with audit.acting(actor):
                renew(
                    short,
                    dry_run=dry_run,
                    only=chosen.names,
                    providers=chosen.providers,
                    force=chosen.force,
                    run=identifier,
                )
        except CertmeshError as exc:  # the history tells the caller
            logger.warning("renewal run failed", extra={"run": identifier, "reason": explain(exc)})
        except Exception:
            logger.exception("renewal run failed", extra={"run": identifier})
        finally:
            busy.release()

    def start(
        actor: audit.Actor, chosen: Selection, identifier: str, dry_run: bool
    ) -> history.Run:
        with audit.acting(actor):
            run = new_run(short, chosen, identifier, dry_run=dry_run)
        known = _recorded(app, run)
        if known:
            return known
        if stopping.is_set() or not busy.acquire(blocking=False):
            raise ConflictError("this server is already busy with a renewal run")
        try:
            history.begin(app.store(), run)
            thread = threading.Thread(
                target=work, args=(actor, chosen, identifier, dry_run), daemon=True
            )
            thread.start()
        except BaseException as exc:
            busy.release()
            known = _recorded(app, run) if isinstance(exc, ConflictError) else None
            if known:  # the same request reached another server just now
                return known
            raise
        threads[:] = [thread]
        return run

    def stop() -> None:
        stopping.set()
        for thread in threads:
            thread.join(STOP_SECONDS)

    return Runner(start, stop)


def _recorded(app: App, run: history.Run) -> history.Run | None:
    """The run that already has this identifier, provided it is the same one."""
    try:
        known = history.find(app.store(), run.id, app.runtime.now())
    except NotFoundError:
        return None
    asked = ("providers", "names", "force", "dry_run")
    if any(getattr(known, name) != getattr(run, name) for name in asked):
        raise ConflictError("this Idempotency-Key belongs to another renewal run")
    return known


def run_identifier(actor: audit.Actor, key: str | None) -> str:
    if key is None:
        return uuid4().hex
    return hashlib.sha256(f"{actor.user}\0{key}".encode()).hexdigest()[:32]

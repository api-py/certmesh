"""How certmesh talks to anything outside the process.

Every outbound request passes through :func:`execute`. It retries by
classification, honours a total deadline and consults one circuit breaker per
upstream.
"""

from __future__ import annotations

import logging
import math
import random
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import count
from typing import Literal

from certmesh.config import ResilienceSection
from certmesh.errors import (
    CertmeshError,
    CircuitOpenError,
    NotSentError,
    OutcomeUnknownError,
    TransientError,
)

logger = logging.getLogger(__name__)

BreakerState = Literal["closed", "open", "half_open"]


@dataclass(frozen=True, slots=True)
class Runtime:
    """Clock, sleep and randomness, passed in so that tests control them."""

    now: Callable[[], datetime]
    monotonic: Callable[[], float]
    sleep: Callable[[float], None]
    random: Callable[[], float]


@dataclass(frozen=True, slots=True)
class Breaker:
    """Circuit breaker operations. The state lives in the closure behind them."""

    check: Callable[[], None]
    succeeded: Callable[[], None]
    failed: Callable[[], None]
    abandoned: Callable[[], None]
    state: Callable[[], BreakerState]


@dataclass(frozen=True, slots=True)
class Upstream:
    """One external dependency with its limits."""

    name: str
    limits: ResilienceSection
    breaker: Breaker
    slots: threading.BoundedSemaphore
    runtime: Runtime


LONGEST_STEP_SECONDS = 1.0

_ends_at: ContextVar[float] = ContextVar("certmesh_ends_at", default=math.inf)


@contextmanager
def time_limit(end: float) -> Iterator[None]:
    """Everything inside stops at ``end`` on the monotonic clock: logins, queues and retries.

    An earlier limit that is already in force stays in force.
    """
    token = _ends_at.set(min(end, _ends_at.get()))
    try:
        yield
    finally:
        _ends_at.reset(token)


def time_left(runtime: Runtime) -> float:
    """Seconds until the current limit. Infinite when there is none."""
    return _ends_at.get() - runtime.monotonic()


def patient_sleep(seconds: float) -> None:
    """Sleep in short steps.

    A stop signal that arrives right before a sleep begins is noticed only when it
    ends. In steps that takes a second at most, however long the pause.
    """
    until = time.monotonic() + seconds
    while (left := until - time.monotonic()) > 0:
        time.sleep(min(left, LONGEST_STEP_SECONDS))


def system_runtime() -> Runtime:
    """The real clock."""
    return Runtime(
        now=lambda: datetime.now(UTC),
        monotonic=time.monotonic,
        sleep=patient_sleep,
        random=random.random,
    )


def make_upstream(name: str, limits: ResilienceSection, runtime: Runtime) -> Upstream:
    """Create an upstream with a closed breaker."""
    breaker = make_breaker(
        name,
        threshold=limits.breaker_failure_threshold,
        recovery_seconds=limits.breaker_recovery_seconds,
        monotonic=runtime.monotonic,
    )
    slots = threading.BoundedSemaphore(limits.max_concurrent_requests)
    return Upstream(name=name, limits=limits, breaker=breaker, slots=slots, runtime=runtime)


def make_breaker(
    name: str, *, threshold: int, recovery_seconds: float, monotonic: Callable[[], float]
) -> Breaker:
    """Create a thread safe breaker that lets a single trial through when half open."""
    lock = threading.Lock()
    failures = 0
    opened_at: float | None = None
    probing = False

    def state() -> BreakerState:
        if opened_at is None:
            return "closed"
        return "half_open" if monotonic() - opened_at >= recovery_seconds else "open"

    def check() -> None:
        nonlocal probing
        with lock:
            if opened_at is None:
                return
            remaining = recovery_seconds - (monotonic() - opened_at)
            if remaining > 0 or probing:
                raise CircuitOpenError(
                    f"{name} keeps failing, requests are paused", retry_after=max(remaining, 1.0)
                )
            probing = True

    def succeeded() -> None:
        nonlocal failures, opened_at, probing
        with lock:
            if opened_at is not None:
                logger.info("circuit closed", extra={"upstream": name})
            failures, opened_at, probing = 0, None, False

    def failed() -> None:
        nonlocal failures, opened_at, probing
        with lock:
            failures, probing = failures + 1, False
            if failures >= threshold:
                opened_at = monotonic()
                logger.warning("circuit open", extra={"upstream": name, "failures": failures})

    def abandoned() -> None:
        nonlocal probing
        with lock:
            probing = False

    return Breaker(check, succeeded, failed, abandoned, state)


def execute[T](
    upstream: Upstream,
    operation: Callable[[], T],
    *,
    idempotent: bool,
    description: str,
) -> T:
    """Run ``operation`` and retry it when that is safe.

    A request that creates something is sent again only when the upstream
    certainly did not process it. If that is unclear the caller gets an
    :class:`OutcomeUnknownError` and has to look the request up.
    """
    end = upstream.runtime.monotonic() + upstream.limits.operation_deadline_seconds
    unclear = False

    def observed() -> T:
        nonlocal unclear
        try:
            return operation()
        except TransientError as exc:
            unclear = unclear or not exc.not_processed
            raise

    try:
        with time_limit(end):
            return _with_retries(upstream, observed, idempotent, description)
    except CertmeshError as exc:
        exc.unclear = exc.unclear or unclear
        raise


def _with_retries[T](
    upstream: Upstream, operation: Callable[[], T], idempotent: bool, description: str
) -> T:
    limits, runtime, breaker = upstream.limits, upstream.runtime, upstream.breaker
    for attempt in count(1):
        breaker.check()
        try:
            result = _in_slot(upstream, operation)
        except NotSentError:
            breaker.abandoned()  # says nothing about the upstream
            raise
        except TransientError as exc:
            breaker.failed()
            if not idempotent and not exc.not_processed:
                raise OutcomeUnknownError(f"{description}: the outcome is unknown, {exc}") from exc
            delay = _backoff(attempt, limits, runtime, exc.retry_after)
            if attempt >= limits.max_attempts or delay >= time_left(runtime):
                raise
            logger.warning(
                "retrying",
                extra={
                    "upstream": upstream.name,
                    "operation": description,
                    "attempt": attempt,
                    "delay_seconds": round(delay, 2),
                    "reason": str(exc),
                },
            )
            runtime.sleep(delay)
        except CertmeshError:
            breaker.succeeded()  # the upstream answered, so it is healthy
            raise
        except BaseException:
            breaker.abandoned()
            raise
        else:
            breaker.succeeded()
            return result
    raise AssertionError("unreachable")


def _in_slot[T](upstream: Upstream, operation: Callable[[], T]) -> T:
    """Run ``operation`` while holding one of the upstream's slots."""
    if not upstream.slots.acquire(timeout=max(time_left(upstream.runtime), 0.0)):
        raise NotSentError(f"{upstream.name}: too many requests are waiting")
    try:
        if time_left(upstream.runtime) <= 0:
            raise NotSentError(f"{upstream.name}: no time is left for this operation")
        return operation()
    finally:
        upstream.slots.release()


def _backoff(
    attempt: int, limits: ResilienceSection, runtime: Runtime, retry_after: float | None
) -> float:
    ceiling = min(limits.backoff_max_seconds, limits.backoff_base_seconds * 2 ** (attempt - 1))
    return max(ceiling * runtime.random(), retry_after or 0.0)

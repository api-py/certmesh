from __future__ import annotations

import threading
import time

import pytest

from certmesh.errors import (
    CircuitOpenError,
    NotSentError,
    OutcomeUnknownError,
    RejectedError,
    TransientError,
)
from certmesh.resilience import Upstream, execute, make_upstream, system_runtime, time_limit
from tests.helpers import Clock, settings_for


@pytest.fixture
def limits(tmp_path):
    return settings_for(tmp_path).resilience


@pytest.fixture
def upstream(limits, clock: Clock) -> Upstream:
    return make_upstream("test", limits, clock.runtime())


def failing(times: int, error: Exception):
    calls: list[int] = []

    def operation() -> str:
        calls.append(1)
        if len(calls) <= times:
            raise error
        return "done"

    return operation, calls


def test_retries_until_it_works(upstream, clock):
    operation, calls = failing(3, TransientError("slow"))
    assert execute(upstream, operation, idempotent=True, description="t") == "done"
    assert len(calls) == 4
    assert clock.pauses == [1.0, 2.0, 4.0]


def test_gives_up_after_the_last_attempt(upstream):
    operation, calls = failing(99, TransientError("down"))
    with pytest.raises(TransientError):
        execute(upstream, operation, idempotent=True, description="t")
    assert len(calls) == upstream.limits.max_attempts


def test_waits_as_long_as_the_server_asks(upstream, clock):
    operation, _ = failing(1, TransientError("busy", retry_after=17))
    execute(upstream, operation, idempotent=True, description="t")
    assert clock.pauses == [17]


def test_never_sleeps_past_the_deadline(upstream, clock):
    operation, calls = failing(99, TransientError("busy", retry_after=1000))
    with pytest.raises(TransientError):
        execute(upstream, operation, idempotent=True, description="t")
    assert len(calls) == 1
    assert clock.pauses == []


def test_a_creating_request_is_never_repeated_blindly(upstream):
    operation, calls = failing(1, TransientError("timeout"))
    with pytest.raises(OutcomeUnknownError):
        execute(upstream, operation, idempotent=False, description="order")
    assert len(calls) == 1


def test_a_creating_request_is_repeated_when_it_never_arrived(upstream):
    operation, calls = failing(1, TransientError("no connection", not_processed=True))
    assert execute(upstream, operation, idempotent=False, description="order") == "done"
    assert len(calls) == 2


def test_rejections_are_final_and_keep_the_breaker_closed(upstream):
    for _ in range(20):
        with pytest.raises(RejectedError):
            execute(upstream, failing(1, RejectedError("no"))[0], idempotent=True, description="t")
    assert upstream.breaker.state() == "closed"


def open_breaker(upstream: Upstream) -> None:
    for _ in range(upstream.limits.breaker_failure_threshold):
        upstream.breaker.failed()


def test_the_breaker_is_shared_between_operations(upstream):
    calls = 0

    def down() -> None:
        nonlocal calls
        calls += 1
        raise TransientError("down")

    for _ in range(5):
        with pytest.raises(TransientError):
            execute(upstream, down, idempotent=True, description="t")
    assert calls == upstream.limits.breaker_failure_threshold
    with pytest.raises(CircuitOpenError):
        execute(upstream, down, idempotent=True, description="t")


def test_the_breaker_recovers_through_one_trial(upstream, clock):
    open_breaker(upstream)
    assert upstream.breaker.state() == "open"
    clock.seconds += upstream.limits.breaker_recovery_seconds
    assert upstream.breaker.state() == "half_open"
    upstream.breaker.check()
    with pytest.raises(CircuitOpenError):
        upstream.breaker.check()
    upstream.breaker.succeeded()
    assert upstream.breaker.state() == "closed"


def test_a_failed_trial_opens_the_breaker_again(upstream, clock):
    open_breaker(upstream)
    clock.seconds += upstream.limits.breaker_recovery_seconds
    upstream.breaker.check()
    upstream.breaker.failed()
    assert upstream.breaker.state() == "open"


def test_an_interrupted_trial_frees_the_slot(upstream, clock):
    open_breaker(upstream)
    clock.seconds += upstream.limits.breaker_recovery_seconds
    with pytest.raises(KeyboardInterrupt):
        execute(upstream, failing(1, KeyboardInterrupt())[0], idempotent=True, description="t")
    execute(upstream, lambda: "ok", idempotent=True, description="t")
    assert upstream.breaker.state() == "closed"


def test_only_so_many_requests_run_at_once(limits):
    upstream = make_upstream(
        "slow", limits.model_copy(update={"max_concurrent_requests": 3}), system_runtime()
    )
    lock = threading.Lock()
    running = 0
    peak = 0

    def operation() -> None:
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.02)
        with lock:
            running -= 1

    threads = [
        threading.Thread(
            target=lambda: execute(upstream, operation, idempotent=True, description="t")
        )
        for _ in range(12)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert peak == 3


def test_a_full_upstream_says_so(limits):
    tight = {"max_concurrent_requests": 1, "operation_deadline_seconds": 0.01, "max_attempts": 1}
    upstream = make_upstream("full", limits.model_copy(update=tight), system_runtime())
    upstream.slots.acquire()
    with pytest.raises(TransientError, match="too many requests") as caught:
        execute(upstream, lambda: None, idempotent=False, description="t")
    assert caught.value.not_processed


def test_an_outer_limit_covers_nested_operations(upstream, clock):
    def slow():
        clock.seconds += 50
        raise TransientError("slow", not_processed=True)

    with time_limit(clock.seconds + 60), pytest.raises(TransientError):
        execute(upstream, slow, idempotent=True, description="x")
    assert clock.seconds <= 110
    with time_limit(clock.seconds), pytest.raises(NotSentError):
        execute(upstream, lambda: 1, idempotent=True, description="x")
    assert execute(upstream, lambda: 1, idempotent=True, description="x") == 1


def test_our_own_delay_is_not_held_against_the_upstream(upstream, clock):
    for _ in range(50):
        with time_limit(clock.seconds), pytest.raises(NotSentError):
            execute(upstream, lambda: 1, idempotent=True, description="x")
    assert upstream.breaker.state() == "closed"


def test_a_long_pause_is_taken_in_short_steps(monkeypatch):
    """Python may miss a signal right before a sleep, so none may be long."""
    now, steps = [0.0], []

    def sleep(seconds):
        steps.append(seconds)
        now[0] += seconds

    monkeypatch.setattr("certmesh.resilience.time.monotonic", lambda: now[0])
    monkeypatch.setattr("certmesh.resilience.time.sleep", sleep)
    system_runtime().sleep(30.5)
    assert sum(steps) == 30.5
    assert max(steps) <= 1

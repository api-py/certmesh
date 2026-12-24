"""The promise that no crash loses a key or orders twice."""

from __future__ import annotations

from dataclasses import replace

import pytest

from certmesh.crypto import build_csr, generate_key
from certmesh.errors import (
    AuthenticationError,
    ConflictError,
    DeliveryError,
    NotFoundError,
    NotSentError,
    OutcomeUnknownError,
    RejectedError,
    StillPendingError,
    TransientError,
    ValidationError,
)
from certmesh.issuance import open_requests, prepare
from certmesh.models import IssueRequest, Submission
from certmesh.renewal import finish, inventory, issue
from tests.helpers import Authority, Clock, FakeProvider, app_for

WANTED = IssueRequest("api.example.com", ("www.example.com",))


class Crash(BaseException):
    """The process dies here."""


@pytest.fixture
def fake(authority: Authority) -> FakeProvider:
    return FakeProvider(authority)


def crash() -> None:
    raise Crash


def test_issue_delivers_and_remembers(tmp_path, clock: Clock, fake):
    fake.polls_before_issue = 3
    app = app_for(tmp_path, clock, provider=fake.provider())
    issued = issue(app, "digicert", WANTED)
    stored = tmp_path / "out" / "api.example.com" / "current" / "private_key.pem"
    assert stored.read_text() == issued.bundle.private_key_pem
    assert open_requests(app.store()) == []
    assert [item.name for item in inventory(app.store())] == ["api.example.com"]


def test_the_key_is_stored_before_the_authority_hears_of_it(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, provider=fake.provider())
    fake.before_submit = lambda: seen.extend(open_requests(app.store()))
    seen = []
    issue(app, "digicert", WANTED)
    assert "PRIVATE KEY" in seen[0].private_key_pem
    assert "PRIVATE KEY" not in repr(seen[0])


@pytest.mark.parametrize("moment", ["before", "after"])
def test_a_crash_around_the_order_orders_once(tmp_path, clock, fake, moment):
    setattr(fake, f"{moment}_submit", crash)
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(Crash):
        issue(app, "digicert", WANTED)
    setattr(fake, f"{moment}_submit", lambda: None)
    [recorded] = open_requests(app.store())
    with pytest.raises(ConflictError, match="may still be under way"):
        finish(app, recorded)
    clock.seconds += 61
    issued = issue(app, "digicert", WANTED)  # simply running it again is enough
    assert len(fake.submissions) == 1
    assert issued.bundle.private_key_pem == recorded.private_key_pem


def test_a_lost_answer_is_looked_up(tmp_path, clock, fake):
    def lose() -> None:
        raise OutcomeUnknownError("read timeout")

    fake.after_submit = lose
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(OutcomeUnknownError):
        issue(app, "digicert", WANTED)
    clock.seconds += 61
    [recorded] = open_requests(app.store())
    assert finish(app, recorded).reference == "order-1"
    assert len(fake.submissions) == 1


def test_without_a_lookup_nothing_is_guessed(tmp_path, clock, fake):
    fake.after_submit = crash
    app = app_for(tmp_path, clock, provider=fake.provider(find=None))
    with pytest.raises(Crash):
        issue(app, "digicert", WANTED)
    clock.seconds += 61
    with pytest.raises(OutcomeUnknownError, match="cannot look up"):
        issue(app, "digicert", WANTED)
    assert len(fake.submissions) == 1


def test_a_crash_while_waiting_continues(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, provider=fake.provider(poll=lambda *_: crash()))
    with pytest.raises(Crash):
        issue(app, "digicert", WANTED)
    again = replace(app, provider=lambda _name: fake.provider())
    issue(again, "digicert", WANTED)
    assert len(fake.submissions) == 1


def test_a_failed_delivery_can_be_repeated(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, provider=fake.provider())
    destination = app.destinations()[0]

    def fail(_provider, _name, _bundle):
        raise DeliveryError("disk full")

    broken = replace(app, destinations=lambda: (replace(destination, write=fail),))
    with pytest.raises(DeliveryError):
        issue(broken, "digicert", WANTED)
    [recorded] = open_requests(app.store())
    assert recorded.stage == "issued"
    issue(app, "digicert", WANTED)
    assert (len(fake.submissions), fake.polls) == (1, 1)


def test_waiting_ends_but_the_request_stays(tmp_path, clock, fake):
    fake.polls_before_issue = 10_000
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(StillPendingError, match="resume"):
        issue(app, "digicert", WANTED)
    assert clock.seconds <= app.settings.issuance.max_wait_seconds
    assert len(open_requests(app.store())) == 1


def test_a_failing_look_does_not_end_the_wait(tmp_path, clock, fake):
    answers = iter([TransientError("504"), TransientError("timeout")])

    def poll(reference, csr_pem):
        problem = next(answers, None)
        if problem:
            raise problem
        return fake.poll(reference, csr_pem)

    app = app_for(tmp_path, clock, provider=fake.provider(poll=poll))
    issue(app, "digicert", WANTED)


@pytest.mark.parametrize(
    "error", [RejectedError("no"), TransientError("refused", not_processed=True)]
)
def test_refused_requests_leave_nothing_behind(tmp_path, clock, fake, error):
    def refuse() -> None:
        raise error

    fake.before_submit = refuse
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(type(error)):
        issue(app, "digicert", WANTED)
    assert open_requests(app.store()) == []


def test_a_late_rejection_is_reported(tmp_path, clock, fake):
    def poll(reference, _csr):
        return Submission(reference, "rejected", message="domain not validated")

    app = app_for(tmp_path, clock, provider=fake.provider(poll=poll))
    with pytest.raises(RejectedError, match="domain not validated"):
        issue(app, "digicert", WANTED)
    assert open_requests(app.store()) == []


def test_a_foreign_certificate_is_never_stored(tmp_path, clock, fake, authority):
    app = app_for(tmp_path, clock)
    other = build_csr(generate_key("ec-p256"), "x.example", (), app.settings.issuance.subject)
    provider = fake.provider(
        poll=lambda reference, _csr: Submission(reference, "issued", pem=authority.bundle(other))
    )
    with pytest.raises(ValidationError):
        issue(replace(app, provider=lambda _name: provider), "digicert", WANTED)
    assert not (tmp_path / "out" / "api.example.com").exists()


def test_another_request_for_the_same_name_is_refused(tmp_path, clock, fake):
    fake.polls_before_issue = 10_000
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(StillPendingError):
        issue(app, "digicert", WANTED)
    with pytest.raises(ConflictError, match="abandon"):
        issue(app, "digicert", IssueRequest("api.example.com", ("other.example.com",)))


def test_a_supplied_signing_request_needs_no_key(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, provider=fake.provider())
    csr = build_csr(generate_key("ec-p256"), "hsm.example", (), app.settings.issuance.subject)
    issue(app, "digicert", IssueRequest(""), csr_pem=csr)
    current = tmp_path / "out" / "hsm.example" / "current"
    assert sorted(path.name for path in current.iterdir()) == [
        "certificate.pem",
        "chain.pem",
        "fullchain.pem",
    ]
    assert inventory(app.store()) == []


def test_destinations_are_checked_before_ordering(tmp_path, clock, fake):
    (tmp_path / "out").write_text("a file, not a directory")
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(DeliveryError):
        issue(app, "digicert", WANTED)
    assert fake.submissions == []


def test_two_processes_that_start_together_share_one_request(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, provider=fake.provider())
    store, desk = app.store(), app.desk()
    wanted = IssueRequest("a.example")
    first = prepare(desk, fake.provider(), wanted)
    blind = iter([None])  # the other process looked just before the record appeared
    racing = replace(store, read=lambda key: next(blind, store.read(key)))
    second = prepare(replace(desk, store=racing), fake.provider(), wanted)
    assert second.csr_pem == first.csr_pem


def test_a_fresh_order_may_take_a_moment_to_appear(tmp_path, clock, fake):
    looks = []

    def poll(reference, csr_pem):
        looks.append(reference)
        if len(looks) < 3:
            raise NotFoundError("404")
        return fake.poll(reference, csr_pem)

    app = app_for(tmp_path, clock, provider=fake.provider(poll=poll))
    assert issue(app, "digicert", IssueRequest("a.example")).name == "a.example"
    assert len(fake.submissions) == 1


@pytest.mark.parametrize(
    "error", [NotSentError("busy"), RejectedError("no"), AuthenticationError("no")]
)
def test_a_refusal_after_an_unclear_attempt_keeps_the_key(tmp_path, clock, fake, error):
    """The first attempt may have arrived. Only a refusal that lasts ends that doubt."""
    error.unclear = True

    def refuse() -> None:
        raise error

    fake.before_submit = refuse
    app = app_for(tmp_path, clock, provider=fake.provider(repeatable=True))
    with pytest.raises(type(error)):
        issue(app, "digicert", IssueRequest("a.example"))
    [kept] = open_requests(app.store())
    error.unclear = False
    clock.seconds += 61
    with pytest.raises(type(error)):  # a later run is not wiser
        issue(app, "digicert", IssueRequest("a.example"))
    [still] = open_requests(app.store())
    assert still.private_key_pem == kept.private_key_pem
    clock.seconds += app.settings.issuance.doubt_seconds
    with pytest.raises(type(error)):
        issue(app, "digicert", IssueRequest("a.example"))
    assert bool(open_requests(app.store())) is not isinstance(error, RejectedError)


def test_a_claim_from_a_wrong_clock_does_not_block(tmp_path, clock, fake):
    clock.seconds = 365 * 86_400
    fake.before_submit = crash
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(Crash):
        issue(app, "digicert", IssueRequest("a.example"))
    clock.seconds = 0
    fake.before_submit = lambda: None
    assert issue(app, "digicert", IssueRequest("a.example")).name == "a.example"


def test_a_damaged_record_hides_no_other(tmp_path, clock, fake):
    fake.polls_before_issue = 10_000
    app = app_for(tmp_path, clock, provider=fake.provider())
    with pytest.raises(StillPendingError, match="working"):
        issue(app, "digicert", IssueRequest("a.example"))
    app.store().write("pending/digicert.b.example", {"stage": "submitted"}, None)
    assert [item.name for item in open_requests(app.store())] == ["a.example"]

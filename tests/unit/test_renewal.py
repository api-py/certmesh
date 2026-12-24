from __future__ import annotations

import random
from dataclasses import replace
from datetime import timedelta

import pytest
import responses

from certmesh.crypto import csr_names, load_csr
from certmesh.errors import (
    ConfigurationError,
    ConflictError,
    NotFoundError,
    RejectedError,
    StillPendingError,
    TransientError,
)
from certmesh.issuance import advance, open_requests, prepare
from certmesh.models import Certificate, IssueRequest, Submission
from certmesh.pushgateway import push, render
from certmesh.renewal import inventory, issue, renew
from certmesh.resilience import make_upstream
from certmesh.state import lease
from tests.helpers import START, FakeProvider, app_for

DAY = 86_400


@pytest.fixture
def fake(authority, clock) -> FakeProvider:
    return FakeProvider(authority, now=clock.runtime().now)


@pytest.fixture
def app(tmp_path, clock, fake):
    return app_for(tmp_path, clock, provider=fake.provider())


def outcomes(report) -> dict[str, str]:
    return {item.name: item.outcome for item in report.items}


def test_a_certificate_is_renewed_once_when_due(app, clock, fake):
    issue(app, "digicert", IssueRequest("a.example"))
    assert outcomes(renew(app)) == {"a.example": "valid"}
    clock.seconds += 61 * DAY
    assert outcomes(renew(app, dry_run=True)) == {"a.example": "due"}
    assert outcomes(renew(app)) == {"a.example": "renewed"}
    assert outcomes(renew(app)) == {"a.example": "valid"}
    assert [item.renewal_of for item in fake.submissions] == ["", "order-1"]


def test_fixed_threshold(tmp_path, clock, fake):
    app = app_for(
        tmp_path, clock, {"CM_RENEWAL_BEFORE_EXPIRY_DAYS": "10"}, provider=fake.provider()
    )
    issue(app, "digicert", IssueRequest("a.example"))
    clock.seconds += 79 * DAY
    assert outcomes(renew(app)) == {"a.example": "valid"}
    clock.seconds += 2 * DAY
    assert outcomes(renew(app)) == {"a.example": "renewed"}


def test_one_failure_does_not_stop_the_others(app, clock, fake):
    for name in ("a.example", "b.example"):
        issue(app, "digicert", IssueRequest(name))
    clock.seconds += 61 * DAY

    def submit(csr_pem, request):
        if request.common_name == "a.example":
            raise TransientError("down", not_processed=True)
        return fake.submit(csr_pem, request)

    broken = replace(app, provider=lambda _name: fake.provider(submit=submit))
    report = renew(broken)
    assert outcomes(report) == {"a.example": "failed", "b.example": "renewed"}
    assert outcomes(renew(app))["a.example"] == "deferred"
    clock.seconds += 3601
    assert outcomes(renew(app))["a.example"] == "renewed"
    assert all(item.failure == "" for item in inventory(app.store()))


def test_open_requests_come_first(app, clock, fake):
    fake.polls_before_issue = 1000
    with pytest.raises(StillPendingError):
        issue(app, "digicert", IssueRequest("a.example"))
    assert outcomes(renew(app, dry_run=True)) == {"a.example": "pending"}
    assert outcomes(renew(app)) == {"a.example": "pending"}
    fake.polls_before_issue = 0
    assert outcomes(renew(app)) == {
        "a.example": "renewed",
    }
    assert len(fake.submissions) == 1


def test_runs_never_overlap(app):
    with (
        lease(app.store(), app.runtime.now, 60),
        pytest.raises(ConflictError, match="holds the lease"),
    ):
        renew(app)


def test_limits_of_a_run(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, {"CM_RENEWAL_MAX_PER_RUN": "1"}, provider=fake.provider())
    for name in ("a.example", "b.example"):
        issue(app, "digicert", IssueRequest(name))
    clock.seconds += 61 * DAY
    assert sorted(outcomes(renew(app)).values()) == ["due", "renewed"]


def test_the_deadline_of_a_run(app, clock, fake):
    for name in ("a.example", "b.example"):
        issue(app, "digicert", IssueRequest(name))
    clock.seconds += 61 * DAY

    def slow(csr_pem, request):
        clock.seconds += 4000
        return fake.submit(csr_pem, request)

    late = replace(app, provider=lambda _name: fake.provider(submit=slow))
    report = renew(late)
    assert report.items[-1].message == "out of time"


def test_selected_names(app):
    issue(app, "digicert", IssueRequest("a.example"))
    assert outcomes(renew(app, only=["a.example"], force=True)) == {"a.example": "renewed"}
    with pytest.raises(ConfigurationError, match=r"not in the inventory: x\.example"):
        renew(app, only=["x.example"])


def discovered(**changes) -> Certificate:
    base = Certificate(
        provider="digicert",
        id="7",
        common_name="old.example",
        reference="70",
        sans=("old.example",),
        status="issued",
        not_before=START - timedelta(days=80),
        not_after=START + timedelta(days=5),
    )
    return replace(base, **changes)


def test_discovery_takes_certificates_over_once(tmp_path, clock, fake):
    found = [
        discovered(),
        discovered(id="6", not_after=START + timedelta(days=1)),
        discovered(id="8", common_name="gone.example", status="revoked"),
        discovered(id="9", common_name="odd.example", not_after=None),
    ]
    provider = fake.provider(list_certificates=lambda _query: iter(found))
    app = app_for(tmp_path, clock, {"CM_RENEWAL_SCOPE": "discovered"}, provider=provider)
    assert outcomes(renew(app)) == {"odd.example": "failed", "old.example": "renewed"}
    assert outcomes(renew(app)) == {"odd.example": "failed", "old.example": "valid"}
    assert [item.renewal_of for item in fake.submissions] == ["70"]


def test_discovery_reports_a_provider_that_is_down(tmp_path, clock, fake):
    def down(_query):
        raise TransientError("503")

    app = app_for(
        tmp_path,
        clock,
        {"CM_RENEWAL_SCOPE": "discovered"},
        provider=fake.provider(list_certificates=down),
    )
    assert outcomes(renew(app)) == {"*": "failed"}


@responses.activate
def test_metrics(app, clock):
    issue(app, "digicert", IssueRequest("a.example"))
    report = renew(app)
    text = render(report)
    assert 'certmesh_renewal_certificates{outcome="valid"} 1' in text
    assert "certmesh_renewal_success 1" in text
    assert 'certmesh_certificate_not_after_timestamp_seconds{certificate="a.example"' in text
    renewal = app.settings.renewal.model_copy(update={"pushgateway_url": "http://push.example"})
    settings = app.settings.model_copy(update={"renewal": renewal})
    responses.put("http://push.example/metrics/job/certmesh/instance/default")
    push(settings, report, make_upstream("push", settings.resilience, clock.runtime()))
    assert responses.calls[0].request.body.endswith("\n")


def two_providers(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, {"CM_PROVIDERS_ENABLED": "digicert,venafi"})
    return replace(app, provider=lambda name: fake.provider(name=name))


def test_a_run_for_one_provider_leaves_the_others_alone(tmp_path, clock, fake):
    app = two_providers(tmp_path, clock, fake)
    issue(app, "digicert", IssueRequest("a.example"))
    issue(app, "venafi", IssueRequest("b.example"))
    clock.seconds += 61 * DAY
    assert outcomes(renew(app, providers=["venafi"], dry_run=True)) == {"b.example": "due"}
    report = renew(app, providers=["venafi"])
    assert outcomes(report) == {"b.example": "renewed"}
    assert report.providers == ("venafi",)
    assert outcomes(renew(app)) == {"a.example": "renewed", "b.example": "valid"}
    with pytest.raises(ConfigurationError, match="a.example"):
        renew(app, only=["a.example"], providers=["venafi"])


def test_open_requests_of_other_providers_stay_untouched(tmp_path, clock, fake):
    app = two_providers(tmp_path, clock, fake)
    prepare(app.desk(), app.provider("digicert"), IssueRequest("a.example"))
    assert renew(app, providers=["venafi"]).items == ()
    assert outcomes(renew(app, providers=["digicert"])) == {"a.example": "renewed"}


def test_runs_overlap_only_for_different_providers(tmp_path, clock, fake):
    app = two_providers(tmp_path, clock, fake)
    held = "lease/renew-digicert"
    with lease(app.store(), app.runtime.now, 60, held):
        assert renew(app, providers=["venafi"]).items == ()
        with pytest.raises(ConflictError, match=held):
            renew(app, providers=["digicert"])
        with pytest.raises(ConflictError, match=held):
            renew(app)
    renew(app)  # the refused runs have left nothing behind


def test_a_provider_that_is_not_enabled_is_refused(tmp_path, clock):
    with pytest.raises(ConfigurationError, match="venafi is not enabled"):
        renew(app_for(tmp_path, clock), providers=["venafi"])


@responses.activate
def test_runs_for_different_providers_keep_their_own_metrics(tmp_path, clock, fake):
    app = two_providers(tmp_path, clock, fake)
    renewal = app.settings.renewal.model_copy(update={"pushgateway_url": "http://push.example"})
    settings = app.settings.model_copy(update={"renewal": renewal})
    responses.put("http://push.example/metrics/job/certmesh/instance/default/run/venafi")
    report = renew(app, providers=["venafi"])
    push(settings, report, make_upstream("push", settings.resilience, clock.runtime()))


def managed(app, clock, *names):
    for name in names:
        issue(app, "digicert", IssueRequest(name))
    clock.seconds += 61 * DAY


def test_slow_orders_do_not_starve_the_others(app, clock, fake):
    """Orders that wait for an approval once used up the time of every run."""
    names = [f"slow{number}.example" for number in range(6)]
    managed(app, clock, *names, "good.example")

    def poll(reference, csr_pem):
        if "slow" in csr_names(load_csr(csr_pem))[0]:
            return Submission(reference, "pending", message="needs approval")
        return fake.poll(reference, csr_pem)

    slow = replace(app, provider=lambda _name: fake.provider(poll=poll))
    began = clock.seconds
    first = outcomes(renew(slow))
    assert first == {**dict.fromkeys(names, "pending"), "good.example": "renewed"}
    assert clock.seconds - began <= app.settings.issuance.max_wait_seconds
    clock.seconds += 30 * DAY
    assert outcomes(renew(slow)) == {**dict.fromkeys(names, "failed"), "good.example": "valid"}


def test_failing_certificates_do_not_use_up_the_limit(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, {"CM_RENEWAL_MAX_PER_RUN": "2"}, provider=fake.provider())
    managed(app, clock, "bad1.example", "bad2.example", "good.example")

    def submit(csr_pem, request):
        if request.common_name.startswith("bad"):
            raise RejectedError("no")
        return fake.submit(csr_pem, request)

    broken = replace(app, provider=lambda _name: fake.provider(submit=submit))
    assert outcomes(renew(broken))["good.example"] == "due"
    clock.seconds += 3601
    assert outcomes(renew(broken))["good.example"] == "renewed"


def test_an_unexpected_error_stops_only_its_own_certificate(app, clock, fake):
    managed(app, clock, "a.example", "b.example")

    def poll(reference, csr_pem):
        if csr_names(load_csr(csr_pem))[0] == "a.example":
            raise OSError("No space left on device")
        return fake.poll(reference, csr_pem)

    broken = replace(app, provider=lambda _name: fake.provider(poll=poll))
    assert outcomes(renew(broken)) == {"a.example": "failed", "b.example": "renewed"}
    assert outcomes(renew(app))["a.example"] == "renewed"


def test_a_lost_order_is_replaced(app, clock, fake):
    """An order that no longer exists once blocked its certificate for ever."""
    managed(app, clock, "a.example")

    def gone(_reference, _csr_pem):
        raise NotFoundError("404")

    broken = replace(app, provider=lambda _name: fake.provider(poll=gone))
    assert outcomes(renew(broken)) == {"a.example": "pending"}
    [request] = open_requests(app.store())
    assert request.private_key_pem  # one 404 may come from a proxy
    clock.seconds += app.settings.issuance.doubt_seconds
    assert outcomes(renew(broken)) == {"a.example": "failed"}
    assert open_requests(app.store()) == []
    clock.seconds += 3601
    assert outcomes(renew(app)) == {"a.example": "renewed"}


def test_a_request_finished_elsewhere_is_not_ordered_again(app, clock, fake):
    managed(app, clock, "a.example")
    fake.polls_before_issue = 1000

    def finished_elsewhere(seconds):
        clock.seconds += seconds
        for request in open_requests(app.store()):
            app.store().delete(request.key)

    runtime = replace(app.runtime, sleep=finished_elsewhere)
    assert outcomes(renew(replace(app, runtime=runtime))) == {"a.example": "due"}
    assert len(fake.submissions) == 2


def test_open_requests_and_due_certificates_take_turns(tmp_path, clock, fake):
    """Seventy orders that wait for an approval once used up every run."""
    app = app_for(tmp_path, clock, provider=fake.provider())
    managed(app, clock, "due.example")

    def slow(reference, csr_pem):
        if reference == "order-1" or csr_names(load_csr(csr_pem))[0] == "due.example":
            return fake.poll(reference, csr_pem)
        clock.seconds += 60
        return Submission(reference, "pending", message="waiting for approval")

    waiting = replace(app, provider=lambda _name: fake.provider(poll=slow))
    desk = app.desk()
    for number in range(70):
        wanted = IssueRequest(f"wait{number}.example")
        advance(desk, waiting.provider(""), prepare(desk, waiting.provider(""), wanted))
    assert outcomes(renew(waiting))["due.example"] == "renewed"


def test_the_alarm_comes_before_the_certificate_expires(app, clock, fake):
    managed(app, clock, "a.example")

    def down(_reference, _csr_pem):
        raise TransientError("HTTP 503")

    broken = replace(app, provider=lambda _name: fake.provider(poll=down))
    [early] = renew(broken).items
    assert (early.outcome, "HTTP 503" in early.message) == ("pending", True)
    clock.seconds += 16 * DAY
    [late] = renew(broken).items
    assert (late.outcome, "days left" in late.message) == ("failed", True)


def test_a_repeated_run_does_not_hide_a_failure(app, clock, fake):
    """A second attempt of the same job once turned a failure into a success."""
    managed(app, clock, "a.example")

    def refuse():
        raise RejectedError("no")

    fake.before_submit = refuse
    assert not renew(app).successful
    again = renew(app)
    assert (outcomes(again), again.successful) == ({"a.example": "deferred"}, False)
    assert "certmesh_renewal_success 0" in render(again)


def test_a_threshold_above_the_lifetime_does_not_order_for_ever(tmp_path, clock, fake):
    fake.lifetime = timedelta(days=30)
    options = {"CM_RENEWAL_BEFORE_EXPIRY_DAYS": "30"}
    app = app_for(tmp_path, clock, options, provider=fake.provider())
    issue(app, "digicert", IssueRequest("a.example"))
    for _ in range(5):
        clock.seconds += DAY
        assert outcomes(renew(app)) == {"a.example": "valid"}
    assert len(fake.submissions) == 1


def test_trouble_after_the_delivery_does_not_order_again(app, clock, fake):
    managed(app, clock, "a.example")
    store = app.store()

    def lost(key):
        store.delete(key)
        raise TransientError("answer lost")

    trouble = replace(app, store=lambda: replace(store, delete=lost))
    assert outcomes(renew(trouble)) == {"a.example": "renewed"}
    clock.seconds += 3601
    assert outcomes(renew(app)) == {"a.example": "valid"}
    assert len(fake.submissions) == 2


def test_the_report_survives_a_failed_cleanup(app, clock):
    managed(app, clock, "a.example")
    store = app.store()

    def keys(prefix):
        if prefix == "requests":
            raise TransientError("no")
        return store.keys(prefix)

    trouble = replace(app, store=lambda: replace(store, keys=keys))
    assert outcomes(renew(trouble)) == {"a.example": "renewed"}


def test_a_damaged_record_stops_only_itself(app, clock):
    managed(app, clock, "a.example")
    app.store().write("inventory/broken", {"name": "broken"}, None)
    record, version = app.store().read("inventory/a.example")
    app.store().write("inventory/a.example", {**record, "from_the_future": 1}, version)
    assert outcomes(renew(app)) == {"broken": "failed", "a.example": "renewed"}


def test_discovery_knows_certificates_with_a_name_of_their_own(tmp_path, clock, fake):
    options = {"CM_RENEWAL_SCOPE": "discovered"}
    listed = []
    provider = fake.provider(list_certificates=lambda _query: iter(listed))
    app = app_for(tmp_path, clock, options, provider=provider)
    issued = issue(app, "digicert", IssueRequest("a.example", name="web"))
    listed.append(discovered(id=issued.certificate_id, not_after=START + timedelta(days=90)))
    clock.seconds += 61 * DAY
    assert outcomes(renew(app)) == {"web": "renewed"}


def test_an_open_request_can_be_selected_by_name(app, fake):
    fake.polls_before_issue = 10_000
    with pytest.raises(StillPendingError):
        issue(app, "digicert", IssueRequest("a.example"))
    fake.polls_before_issue = 0
    assert outcomes(renew(app, only=["a.example"])) == {"a.example": "renewed"}


def test_no_open_request_is_always_the_last(tmp_path, clock, fake):
    """An issued certificate behind many slow requests is collected within a few runs."""
    app = app_for(tmp_path, clock, provider=fake.provider())

    def slow(reference, csr_pem):
        if csr_names(load_csr(csr_pem))[0] == "z.example":
            return fake.poll(reference, csr_pem)
        clock.seconds += 60
        return Submission(reference, "pending", message="waiting for approval")

    chance = replace(app.runtime, random=random.Random(1).random)
    app = replace(app, runtime=chance, provider=lambda _name: fake.provider(poll=slow))
    for name in [*(f"a{number}.example" for number in range(70)), "z.example"]:
        advance(
            app.desk(), app.provider(""), prepare(app.desk(), app.provider(""), IssueRequest(name))
        )
    collected = [outcomes(renew(app)).get("z.example") == "renewed" for _ in range(10)]
    assert any(collected)

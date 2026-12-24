"""ACM exports, the history of runs and the renewal routes of the API."""

from __future__ import annotations

import threading
from dataclasses import replace
from datetime import timedelta

import pytest

from certmesh import history
from certmesh.api.renewals import make_runner
from certmesh.audit import Actor, acting, local_user
from certmesh.crypto import build_csr, bundle_for_csr, generate_key, key_to_pem
from certmesh.errors import ConflictError, NotFoundError, TransientError
from certmesh.models import IssueRequest
from certmesh.providers.acm import make_acm
from certmesh.renewal import Selection, issue, renew
from certmesh.state import lease
from tests.helpers import START, FakeProvider, app_for

DAY = 86_400


def outcomes(report) -> dict[str, str]:
    return {item.name: item.outcome for item in report.items}


@pytest.fixture
def fake(authority, clock) -> FakeProvider:
    return FakeProvider(authority, now=clock.runtime().now)


# ----------------------------------------------------------------- acm exports


@pytest.fixture
def amazon(tmp_path, clock, authority, fake):
    """ACM with certificates that a test can renew behind the back of certmesh."""

    class Amazon:
        def __init__(self) -> None:
            self.entries: dict[str, dict] = {}
            self.exported: list[str] = []
            self.trouble: Exception | None = None

        def put(self, arn: str, name: str, *, start=START, days: int = 198, **changes) -> None:
            self.entries[arn] = {
                "CertificateArn": arn,
                "DomainName": name,
                "Status": "ISSUED",
                "Type": "AMAZON_ISSUED",
                "ExportOption": "ENABLED",
                "NotBefore": start,
                "NotAfter": start + timedelta(days=days),
                **changes,
            }

        def call(self, operation: str, **_parameters):
            assert operation == "list_certificates"
            if self.trouble:
                raise self.trouble
            return {"CertificateSummaryList": list(self.entries.values())}

        def export(self, arn: str):
            self.exported.append(arn)
            key = generate_key("ec-p256")
            subject = app_for(tmp_path, clock).settings.issuance.subject
            csr = build_csr(key, self.entries[arn]["DomainName"], (), subject)
            return bundle_for_csr(authority.bundle(csr), csr, key_to_pem(key))

        def app(self, export: str = "*", **environ: str):
            environ |= {"CM_PROVIDERS_ENABLED": "digicert,acm", "CM_ACM_EXPORT": export}
            built = app_for(tmp_path, clock, environ)
            known = {"acm": make_acm(self.call), "digicert": fake.provider()}
            operations = replace(built.acm(), export=self.export)
            return replace(built, provider=known.__getitem__, acm=lambda: operations)

    return Amazon()


def test_acm_certificates_follow_a_renewal_by_aws(amazon, clock, tmp_path):
    amazon.put("arn:1", "*.a.example")
    app = amazon.app()
    assert outcomes(renew(app, dry_run=True)) == {"wildcard.a.example": "due"}
    assert amazon.exported == []
    assert outcomes(renew(app)) == {"wildcard.a.example": "exported"}
    assert (tmp_path / "out" / "wildcard.a.example" / "current" / "private_key.pem").exists()
    assert outcomes(renew(app)) == {"wildcard.a.example": "valid"}
    amazon.put("arn:1", "*.a.example", start=START + timedelta(days=150))
    assert outcomes(renew(app)) == {"wildcard.a.example": "exported"}
    assert amazon.exported == ["arn:1", "arn:1"]


def test_only_selected_and_exportable_certificates_leave_acm(amazon):
    amazon.put("arn:1", "a.example")
    amazon.put("arn:2", "b.example")
    amazon.put("arn:3", "closed.example", ExportOption="DISABLED")
    amazon.put("arn:4", "private.example", Type="PRIVATE", ExportOption="DISABLED")
    report = renew(amazon.app("a.example,arn:4,closed.example,gone.example"))
    assert outcomes(report) == {
        "a.example": "exported",
        "private.example": "exported",
        "closed.example": "failed",
        "gone.example": "failed",
    }
    assert sorted(amazon.exported) == ["arn:1", "arn:4"]


def test_a_wildcard_name_selects_only_itself(amazon):
    amazon.put("arn:1", "*.a.example")
    amazon.put("arn:2", "b.a.example")
    assert outcomes(renew(amazon.app("*.a.example"))) == {"wildcard.a.example": "exported"}


def test_the_newest_certificate_of_a_name_wins(amazon):
    amazon.put("arn:new", "a.example", start=START + timedelta(days=1))
    amazon.put("arn:old", "a.example")
    renew(amazon.app())
    assert amazon.exported == ["arn:new"]


def test_an_export_never_replaces_the_certificate_of_another_provider(amazon):
    amazon.put("arn:1", "a.example")
    app = amazon.app()
    issue(app, "digicert", IssueRequest("a.example"))
    assert [item.outcome for item in renew(app).items] == ["valid", "failed"]
    assert amazon.exported == []


def test_one_failing_export_does_not_stop_the_others(amazon):
    amazon.put("arn:1", "a.example")
    amazon.put("arn:2", "b.example")
    app = amazon.app()

    def export(arn: str):
        if arn == "arn:1":
            raise TransientError("throttled")
        return amazon.export(arn)

    broken = replace(app, acm=lambda: replace(app.acm(), export=export))
    assert outcomes(renew(broken)) == {"a.example": "failed", "b.example": "exported"}
    assert outcomes(renew(app)) == {"a.example": "exported", "b.example": "valid"}


def test_acm_being_down_is_reported(amazon):
    app = amazon.app()
    issue(app, "digicert", IssueRequest("a.example"))
    amazon.trouble = TransientError("down")
    assert outcomes(renew(app)) == {"a.example": "valid", "*": "failed"}
    assert outcomes(renew(app, providers=["digicert"])) == {"a.example": "valid"}


def test_the_alarm_when_aws_does_not_renew(amazon, clock):
    amazon.put("arn:1", "a.example")
    app = amazon.app()
    renew(app)
    clock.seconds += 169 * DAY
    [item] = renew(app).items
    assert (item.outcome, item.message) == ("failed", "29 days left, AWS has not renewed it")


def test_an_export_can_be_repeated_by_name(amazon):
    amazon.put("arn:1", "a.example")
    amazon.put("arn:2", "b.example")
    for selection in ("*", "a.example,b.example"):
        app = amazon.app(selection)
        renew(app)
        amazon.exported.clear()
        report = renew(app, only=["a.example"], force=True)
        assert (outcomes(report), amazon.exported) == ({"a.example": "exported"}, ["arn:1"])


# --------------------------------------------------------------------- history


@pytest.fixture
def app(tmp_path, clock, fake):
    return app_for(tmp_path, clock, provider=fake.provider())


def test_runs_are_recorded_with_who_and_what(app, clock, caplog):
    caplog.set_level("INFO", "certmesh.audit")
    issue(app, "digicert", IssueRequest("a.example"))
    issue(app, "digicert", IssueRequest("b.example"))
    clock.seconds += 61 * DAY
    with acting(Actor("cli", "ann", "Ann")):
        report = renew(app, only=["a.example"])
    clock.seconds += 1
    renew(app)
    latest, first = history.runs(app.store(), app.runtime.now())
    assert (first.id, first.state, first.source, first.user) == (
        report.run,
        "finished",
        "cli",
        "ann",
    )
    assert (dict(first.counts), first.names) == ({"renewed": 1}, ("a.example",))
    assert dict(latest.counts) == {"valid": 1, "renewed": 1}
    assert [item["name"] for item in latest.items] == ["b.example"]
    [only] = history.runs(app.store(), app.runtime.now(), certificate="a.example")
    assert only.id == first.id
    assert history.runs(app.store(), app.runtime.now(), provider="venafi") == []
    of_run = [item.event for item in caplog.records if getattr(item, "run", "") == first.id]
    assert of_run == [
        "renewal_started",
        "certificate_delivered",
        "renewal",
        "renewal_finished",
    ]


def test_a_failed_run_is_recorded_and_a_plan_is_not(app):
    renew(app, dry_run=True)
    assert history.runs(app.store(), app.runtime.now()) == []
    with lease(app.store(), app.runtime.now, 60), pytest.raises(ConflictError):
        renew(app)
    [run] = history.runs(app.store(), app.runtime.now())
    assert (run.state, "holds the lease" in run.message) == ("failed", True)


def test_a_stopped_run_is_recorded_as_interrupted(app, clock, fake):
    issue(app, "digicert", IssueRequest("a.example"))
    clock.seconds += 61 * DAY

    def stopped(*_args):
        raise SystemExit(143)

    with pytest.raises(SystemExit):
        renew(replace(app, provider=lambda _name: fake.provider(submit=stopped)))
    assert history.runs(app.store(), app.runtime.now())[0].state == "interrupted"


def test_the_history_has_a_limit_and_survives_damage(tmp_path, clock, fake):
    app = app_for(tmp_path, clock, {"CM_RENEWAL_HISTORY_RUNS": "2"}, provider=fake.provider())
    app.store().write("runs/broken", {"id": "broken"}, None)
    ids = []
    for _ in range(4):
        clock.seconds += 1
        ids.append(renew(app).run)
    assert [run.id for run in history.runs(app.store(), app.runtime.now())] == ids[:1:-1]


def test_a_history_that_cannot_be_written_stops_nothing(app, clock, caplog):
    issue(app, "digicert", IssueRequest("a.example"))
    store = app.store()

    def write(key, value, version):
        if key.startswith("runs/"):
            raise TransientError("full")
        return store.write(key, value, version)

    broken = replace(app, store=lambda: replace(store, write=write))
    assert outcomes(renew(broken)) == {"a.example": "valid"}
    assert "run not recorded" in caplog.text


def test_a_long_report_keeps_the_problems(app, clock):
    from certmesh.report import Report, ReportItem

    items = [ReportItem(f"n{n}", "acme", "renewed") for n in range(300)]
    items.append(ReportItem("bad", "acme", "failed", message="x\ny" * 500))
    run = history.with_report(
        history.Run("1", "running", "cli", "", "", START.isoformat(), START.isoformat()),
        Report(START, START, tuple(items)),
    )
    assert run.items[0]["name"] == "bad"
    assert len(run.items[0]["message"]) == history.LONGEST_MESSAGE
    assert (len(run.items), run.items_left_out) == (150, 151)


def test_a_user_without_an_entry_has_a_number(monkeypatch):
    def unknown():
        raise KeyError("no such user")

    monkeypatch.setattr("getpass.getuser", unknown)
    assert local_user("cli").user.startswith("uid ")


# ---------------------------------------------------------------- runs by the api

ANN = Actor("api", "u-1", "Ann")
ALL = Selection()


def wait(runner_app, identifier: str, state: str) -> history.Run:
    deadline = threading.Event()
    for _ in range(200):
        run = history.find(runner_app.store(), identifier, runner_app.runtime.now())
        if run.state == state:
            return run
        deadline.wait(0.02)
    raise AssertionError(run)


def test_the_api_starts_a_run_once(app):
    issue(app, "digicert", IssueRequest("a.example"))
    runner = make_runner(app)
    assert runner.start(ANN, ALL, "a" * 32, False).state == "running"
    done = wait(app, "a" * 32, "finished")
    assert (done.user, done.source, dict(done.counts)) == ("u-1", "api", {"valid": 1})
    assert runner.start(ANN, ALL, "a" * 32, False).state == "finished"
    with pytest.raises(ConflictError, match="Idempotency-Key"):
        runner.start(ANN, ALL, "a" * 32, True)


def test_a_server_runs_one_renewal_at_a_time_and_stops_it(app, clock, fake):
    issue(app, "digicert", IssueRequest("a.example"))
    issue(app, "digicert", IssueRequest("b.example"))
    clock.seconds += 61 * DAY
    started, go = threading.Event(), threading.Event()

    def slow(csr_pem, request):
        started.set()
        go.wait(5)
        return fake.submit(csr_pem, request)

    runner = make_runner(replace(app, provider=lambda _name: fake.provider(submit=slow)))
    runner.start(ANN, ALL, "a" * 32, False)
    assert started.wait(5)
    with pytest.raises(ConflictError, match="already busy"):
        runner.start(ANN, ALL, "b" * 32, False)
    threading.Timer(0.1, go.set).start()
    runner.stop()
    ended = wait(app, "a" * 32, "finished")
    assert ended.counts["failed"] == 1  # out of time, the next run renews it
    with lease(app.store(), app.runtime.now, 60):  # nothing is held any more
        pass
    with pytest.raises(ConflictError):
        runner.start(ANN, ALL, "c" * 32, False)


def test_a_run_whose_server_died_is_not_running_for_ever(app, clock):
    from certmesh.renewal import new_run

    history.begin(app.store(), new_run(app, ALL, "a" * 32, dry_run=False))
    assert history.find(app.store(), "a" * 32, app.runtime.now()).state == "running"
    clock.seconds += DAY
    assert history.find(app.store(), "a" * 32, app.runtime.now()).state == "interrupted"
    with pytest.raises(NotFoundError):
        history.find(app.store(), "b" * 32, app.runtime.now())

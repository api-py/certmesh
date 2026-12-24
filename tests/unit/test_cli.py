"""The command line through its real entry point."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from datetime import timedelta

import pytest

from certmesh import cli
from certmesh.errors import (
    AuthenticationError,
    ConfigurationError,
    ConflictError,
    DeliveryError,
    InputError,
    NotFoundError,
    OutcomeUnknownError,
    PartialFailureError,
    RejectedError,
    StillPendingError,
    TransientError,
    ValidationError,
)
from certmesh.models import Certificate
from tests.helpers import START, FakeProvider, app_for


@pytest.fixture
def fake(authority, clock) -> FakeProvider:
    return FakeProvider(authority, now=clock.runtime().now)


@pytest.fixture
def run(tmp_path, clock, fake, monkeypatch, capsys):
    """Run a command and return exit code, standard output and standard error."""
    known = Certificate(
        "digicert", "7", "a.example", status="issued", not_after=START + timedelta(days=3)
    )
    parts = {
        "list_certificates": lambda _query: iter([known, known]),
        "describe": lambda _id: known,
        "download": lambda _id: "PEM\n",
        "revoke": lambda *args: revoked.append(args),
    }
    revoked: list[tuple] = []
    options: dict[str, str] = {}

    def opened(_settings):
        return app_for(tmp_path, clock, options, fake.provider(**parts))

    monkeypatch.setattr(cli, "open_app", opened)
    monkeypatch.setattr(signal, "signal", lambda *_args: None)

    def execute(*arguments: str):
        with pytest.raises(SystemExit) as caught:
            cli.main(arguments)
        captured = capsys.readouterr()
        return int(caught.value.code), captured.out, captured.err

    execute.revoked = revoked
    execute.parts = parts
    execute.options = options
    return execute


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (RejectedError("x"), 1),
        (ValidationError("x"), 1),
        (ConflictError("x"), 1),
        (DeliveryError("x"), 1),
        (OutcomeUnknownError("x"), 1),
        (InputError("x"), 2),
        (ConfigurationError("x"), 3),
        (AuthenticationError("x"), 4),
        (NotFoundError("x"), 5),
        (TransientError("x"), 6),
        (StillPendingError("x"), 6),
        (PartialFailureError("x"), 7),
        (RuntimeError("secret detail"), 70),
        (KeyboardInterrupt(), 130),
    ],
)
def test_exit_codes(run, error, code):
    def fail(_id):
        raise error

    run.parts["describe"] = fail
    status, out, err = run("show", "digicert", "7")
    assert (status, out) == (code, "")
    assert err
    assert "Traceback" not in err
    assert "secret detail" not in err


@pytest.mark.parametrize(
    "arguments",
    [
        ("nonsense",),
        ("show", "digicert"),
        ("list", "nobody"),
        ("issue", "digicert"),
        ("issue", "digicert", "--cn", "a", "--csr", "-"),
        ("renew", "--force"),
    ],
)
def test_usage_errors(run, arguments):
    status, _, err = run(*arguments)
    assert status == 2
    assert "Usage:" in err


def test_listing_as_table_and_json(run):
    status, out, _ = run("list", "digicert", "--expiring-within", "5", "--limit", "1")
    assert status == 0
    assert out.splitlines()[0].split() == ["ID", "COMMON", "NAME", "STATUS", "NOT", "AFTER"]
    assert len(out.splitlines()) == 2
    status, out, _ = run("--json", "list", "digicert")
    assert [item["id"] for item in json.loads(out)] == ["7", "7"]
    assert run("list", "digicert", "--expiring-within", "1")[2].strip() == "Nothing found."


def test_show_download_and_revoke(run):
    assert json.loads(run("show", "digicert", "7")[1])["common_name"] == "a.example"
    assert run("download", "digicert", "7")[1] == "PEM\n"
    assert run("revoke", "digicert", "7", "--reason", "superseded", "--yes")[0] == 0
    assert run.revoked == [("7", "superseded", "")]


def test_unsupported_operations(run):
    run.parts["list_certificates"] = None
    assert run("list", "digicert")[0] == 2


def test_issue_renew_and_forget(run, tmp_path, clock):
    status, out, err = run("issue", "digicert", "--cn", "a.example", "--san", "b.example")
    assert status == 0
    location = json.loads(out)["locations"]["filesystem"]
    assert os.path.exists(f"{location}/private_key.pem")
    assert "PRIVATE KEY" not in out + err
    assert run("renew", "--dry-run")[0] == 0
    clock.seconds += 61 * 86_400
    status, out, _ = run("renew", "--dry-run")
    assert (status, "due" in out) == (8, True)
    assert run("renew")[0] == 0
    assert "a.example" in run("managed")[1]
    run("forget", "a.example")
    assert "Nothing found" in run("managed")[2]


def test_failed_renewals_exit_seven(run, clock, fake):
    run("issue", "digicert", "--cn", "a.example")
    clock.seconds += 61 * 86_400

    def refuse():
        raise RejectedError("no")

    fake.before_submit = refuse
    status, out, _ = run("renew")
    assert (status, "failed" in out) == (7, True)


def test_a_dead_pushgateway_does_not_fail_the_run(run):
    run.options["CM_RENEWAL_PUSHGATEWAY_URL"] = "http://127.0.0.1:1"
    assert run("renew")[0] == 0


def test_pending_resume_and_abandon(run, clock, fake):
    assert "no open requests" in run("resume")[1]
    fake.polls_before_issue = 10_000
    assert run("issue", "digicert", "--cn", "a.example")[0] == 6
    assert run("issue", "digicert", "--cn", "b.example")[0] == 6
    assert "submitted" in run("pending")[1]
    assert run("resume")[0] == 7
    assert run("resume", "a.example")[0] == 6
    assert run("abandon", "digicert", "b.example", "--yes")[0] == 0
    assert run("abandon", "digicert", "b.example", "--yes")[0] == 5
    fake.polls_before_issue = 0
    assert run("resume")[0] == 0


def test_configuration_commands(run, monkeypatch):
    assert "tls_verify: true" in run("config", "defaults")[1]
    monkeypatch.setenv("CM_RENEWAL_PUSHGATEWAY_URL", "https://user:hunter2@push.example")
    status, out, _ = run("config", "show")
    assert (status, "hunter2" in out) == (0, False)
    status, out, _ = run("config", "check")
    assert (status, out.count("ok")) == (0, 4)
    run.options["CM_STATE_FILESYSTEM_PATH"] = "/proc/nowhere"
    status, out, _ = run("config", "check")
    assert (status, "failed  state store" in out) == (1, True)


@pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
def test_completion_scripts(run, shell):
    status, out, _ = run("completion", shell)
    assert (status, "_CERTMESH_COMPLETE" in out) == (0, True)


def test_acm_commands(run, tmp_path, clock, authority, monkeypatch):
    from dataclasses import replace

    from certmesh.crypto import build_csr, bundle_for_csr, generate_key, key_to_pem
    from certmesh.providers.acm import AcmOperations

    key = generate_key("ec-p256")
    app = app_for(tmp_path, clock, {"CM_ACM_EXPORT_PASSPHRASE": "p"})
    csr = build_csr(key, "a.example", (), app.settings.issuance.subject)
    bundle = bundle_for_csr(authority.bundle(csr), csr, key_to_pem(key))
    seen = []
    operations = AcmOperations(
        request=lambda wanted, exportable: f"arn:{wanted.common_name}:{exportable}",
        records=lambda _id: [{"name": "_x", "type": "CNAME", "value": "y"}],
        publish=lambda _id: 1,
        export=lambda _id, _passphrase: bundle,
        renew=seen.append,
        delete=seen.append,
    )
    monkeypatch.setattr(cli, "open_app", lambda _s: replace(app, acm=lambda: operations))
    assert run("acm", "request", "--cn", "a", "--exportable")[1] == "arn:a:True\n"
    assert "CNAME" in run("acm", "records", "x", "--publish")[1]
    assert "a.example" in run("acm", "export", "x")[1]
    run("acm", "renew", "x")
    run("acm", "delete", "x", "--yes")
    assert seen == ["x", "x"]
    bare = app_for(tmp_path, clock)
    monkeypatch.setattr(cli, "open_app", lambda _s: replace(bare, acm=lambda: operations))
    assert run("acm", "export", "x")[0] == 3


def test_installed_program_reports_usage_without_a_traceback():
    done = subprocess.run(
        [sys.executable, "-m", "certmesh", "show"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 2
    assert "Traceback" not in done.stderr


def test_termination_unwinds_and_releases_the_lease(tmp_path):
    """What ECS and Kubernetes do when they stop a container."""
    program = """
import signal, sys, time
from certmesh import cli
from certmesh.state import filesystem_store, lease
from certmesh.resilience import system_runtime
from pathlib import Path
signal.signal(signal.SIGTERM, cli._terminate)
with lease(filesystem_store(Path(sys.argv[1])), system_runtime().now, 600):
    print("held", flush=True)
    time.sleep(30)
"""
    process = subprocess.Popen(
        [sys.executable, "-c", program, str(tmp_path)], stdout=subprocess.PIPE, text=True
    )
    with process:
        assert process.stdout.readline() == "held\n"
        started = time.monotonic()
        process.terminate()
        assert process.wait(10) == 143
    assert time.monotonic() - started < 5
    record = json.loads((tmp_path / "lease" / "renew.json").read_text())
    assert record["holder"] == ""

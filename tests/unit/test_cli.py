"""The command line through its real entry point."""

from __future__ import annotations

import json
import os
import signal
import socket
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
        (ConflictError("x"), 6),
        (DeliveryError("x"), 1),
        (OutcomeUnknownError("x"), 6),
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
    app = app_for(tmp_path, clock)
    csr = build_csr(key, "a.example", (), app.settings.issuance.subject)
    bundle = bundle_for_csr(authority.bundle(csr), csr, key_to_pem(key))
    seen = []
    operations = AcmOperations(
        request=lambda wanted, exportable: f"arn:{wanted.common_name}:{exportable}",
        records=lambda _id: [{"name": "_x", "type": "CNAME", "value": "y"}],
        publish=lambda _id: 1,
        export=lambda _id: bundle,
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


def test_history(run, clock):
    run("issue", "digicert", "--cn", "a.example")
    clock.seconds += 61 * 86_400
    assert run("renew")[0] == 0
    status, out, _ = run("history")
    assert (status, "1 renewed" in out, " cli " in out) == (0, True, True)
    assert "renewed" in run("history", "--name", "A.example")[1]
    [recorded] = json.loads(run("--json", "history", "--provider", "digicert")[1])
    assert recorded["name"] == "a.example"
    [whole] = json.loads(run("--json", "history")[1])
    assert whole["counts"] == {"renewed": 1}


def test_changes_leave_an_audit_trail_at_every_log_level(run, monkeypatch):
    monkeypatch.setenv("CM_LOGGING_LEVEL", "ERROR")
    monkeypatch.setenv("CM_LOGGING_FORMAT", "json")
    errors = run("forget", "a.example")[2]
    [line] = [json.loads(text) for text in errors.splitlines() if text.startswith("{")]
    assert (line["event"], line["source"]) == ("certificate_forgotten", "cli")
    assert line["user"]


def test_installed_program_reports_usage_without_a_traceback():
    done = subprocess.run(
        [sys.executable, "-m", "certmesh", "show"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 2
    assert "Traceback" not in done.stderr


def test_termination_unwinds_and_releases_the_lease(tmp_path):
    """What ECS and Kubernetes do when they stop a container."""
    program = """
import signal, sys
from certmesh import cli
from certmesh.state import filesystem_store, lease
from certmesh.resilience import system_runtime
from pathlib import Path
signal.signal(signal.SIGTERM, cli._terminate)
with lease(filesystem_store(Path(sys.argv[1])), system_runtime().now, 600):
    print("held", flush=True)
    system_runtime().sleep(30)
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


def test_check_finds_settings_that_cannot_issue(run):
    def incomplete():
        raise ConfigurationError("no product")

    run.parts["check"] = incomplete
    status, out, _ = run("config", "check")
    assert (status, "failed  provider digicert: no product" in out) == (3, True)


def test_a_failed_discovery_fails_the_dry_run(run):
    def down(_query):
        raise TransientError("down")

    run.options["CM_RENEWAL_SCOPE"] = "discovered"
    run.parts["list_certificates"] = down
    assert run("renew", "--dry-run")[0] == 7


def test_a_configuration_in_another_encoding(run, tmp_path):
    path = tmp_path / "latin.yaml"
    path.write_bytes("logging: {level: \xe9}".encode("latin-1"))
    status, _, err = run("--config", str(path), "config", "show")
    assert (status, "UTF-8" in err) == (3, True)


SERVER = """
import sys, threading
from certmesh import cli
from certmesh.api import server
from fastapi import FastAPI
def api(*_args):
    app = FastAPI()
    @app.get("/")
    def hang():
        print("busy", flush=True)
        threading.Event().wait(60)
    return app
server.create_api = api
cli.main(["serve"])
"""


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_the_server_stops_although_an_authority_hangs(tmp_path):
    ports = free_port(), free_port()
    environ = {
        **os.environ,
        "CM_API_PORT": str(ports[0]),
        "CM_API_METRICS_PORT": str(ports[1]),
        "CM_API_SHUTDOWN_SECONDS": "1",
        "CM_STATE_FILESYSTEM_PATH": str(tmp_path),
    }
    with subprocess.Popen(
        [sys.executable, "-c", SERVER], env=environ, stdout=subprocess.PIPE, text=True
    ) as process:
        try:
            for _ in range(200):
                try:
                    caller = socket.create_connection(("127.0.0.1", ports[0]))
                    break
                except OSError:
                    time.sleep(0.05)
            with caller:
                caller.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                assert process.stdout.readline() == "busy\n"
                process.terminate()
                assert process.wait(10) == 143
        finally:
            process.kill()


def test_a_busy_metrics_port_is_a_configuration_error(tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as taken:
        environ = {
            **os.environ,
            "CM_API_METRICS_PORT": str(taken.getsockname()[1]),
            "CM_API_AUTH_ENABLED": "false",
            "CM_STATE_FILESYSTEM_PATH": str(tmp_path),
        }
        done = subprocess.run(
            [sys.executable, "-m", "certmesh", "serve"],
            env=environ,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    assert (done.returncode, "cannot serve metrics" in done.stderr) == (3, True)


def test_the_mcp_server_stops_while_its_client_is_silent(tmp_path):
    environ = {**os.environ, "CM_STATE_FILESYSTEM_PATH": str(tmp_path)}
    hello = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    }
    with subprocess.Popen(
        [sys.executable, "-m", "certmesh", "mcp"],
        env=environ,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            process.stdin.write(json.dumps(hello) + "\n")
            process.stdin.flush()
            assert "result" in process.stdout.readline()
            process.terminate()
            assert process.wait(10) == 143
        finally:
            process.kill()

"""The remote adapter against the real API, and the MCP server through its real client."""

from __future__ import annotations

import json
import threading
from dataclasses import replace

import anyio
import pytest
import responses
import uvicorn
from mcp import Client

from certmesh import portforward
from certmesh.api.server import create_api
from certmesh.errors import (
    ConfigurationError,
    InputError,
    NotFoundError,
    RejectedError,
    TransientError,
)
from certmesh.issuance import open_requests
from certmesh.mcp_server import create_mcp_server
from certmesh.models import Certificate, CertificateQuery, IssueRequest
from certmesh.renewal import inventory, issue
from tests.helpers import START, Clock, FakeProvider, app_for

KNOWN = Certificate("digicert", "arn:aws/7", "a.example", sans=("a.example",), not_after=START)


@pytest.fixture
def fake(authority) -> FakeProvider:
    return FakeProvider(authority)


@pytest.fixture
def parts():
    return {
        "list_certificates": lambda _query: iter([KNOWN]),
        "describe": lambda _id: KNOWN,
        "download": lambda _id: "PEM",
        "revoke": lambda *_args: None,
    }


@pytest.fixture
def remote(tmp_path, clock, fake, parts):
    """An application whose providers live behind a real server on a real socket."""
    environ = {"CM_API_AUTH_ENABLED": "false", "CM_ISSUANCE_POLL_INTERVAL_SECONDS": "0.001"}
    behind = replace(
        app_for(tmp_path / "server", Clock(), environ),
        provider=lambda _name: fake.provider(**parts),
    )
    ticking = replace(behind.runtime, monotonic=iter(range(10**9)).__next__)
    config = uvicorn.Config(
        create_api(replace(behind, runtime=ticking)), port=0, log_config=None, lifespan="off"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run)
    thread.start()
    while not server.started:
        threading.Event().wait(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield app_for(
        tmp_path / "client",
        clock,
        {"CM_REMOTE_URL": f"http://127.0.0.1:{port}", "CM_REMOTE_TOKEN": "t"},
    )
    server.should_exit = True
    thread.join()


def test_everything_works_remotely(remote):
    provider = remote.provider("digicert")
    assert list(provider.list_certificates(CertificateQuery())) == [KNOWN]
    assert provider.describe("arn:aws/7") == KNOWN
    assert provider.download("arn:aws/7") == "PEM"
    provider.revoke("arn:aws/7", "superseded", "")


def test_issuing_remotely_keeps_the_key_here(remote, fake, tmp_path):
    issued = issue(remote, "digicert", IssueRequest("a.example"))
    assert issued.reference == "order-1"  # what a renewal needs
    assert "PRIVATE KEY" in issued.bundle.private_key_pem
    server_files = [p for p in (tmp_path / "server").rglob("*") if p.is_file()]
    assert server_files
    assert not any("PRIVATE KEY" in path.read_text() for path in server_files)
    assert [item.reference for item in inventory(remote.store())] == ["order-1"]


def test_remote_refusals_arrive(remote, fake, parts):
    def refuse():
        raise RejectedError("not allowed")

    fake.before_submit = refuse
    with pytest.raises(RejectedError, match="not allowed"):
        issue(remote, "digicert", IssueRequest("a.example"))
    parts["describe"] = lambda _id: (_ for _ in ()).throw(NotFoundError("x"))
    with pytest.raises(NotFoundError):
        remote.provider("digicert").describe("1")


# ------------------------------------------------------------- port forwarding


@responses.activate
def test_a_conflict_at_the_server_keeps_the_key(tmp_path, clock):
    """The first copy of the request may still be on its way to the authority."""
    app = app_for(tmp_path, clock, {"CM_REMOTE_URL": "https://certmesh.example"})
    responses.post("https://certmesh.example/v1/requests", status=502)
    responses.post("https://certmesh.example/v1/requests", status=409, json={"title": "busy"})
    with pytest.raises(TransientError, match="being recorded"):
        issue(app, "digicert", IssueRequest("a.example"))
    assert len(open_requests(app.store())) == 1


@pytest.mark.parametrize(
    "address", ["k8s://ns", "k8s://ns/svc", "k8s://--flag/svc:80", "k8s://ns/svc:80 -x"]
)
def test_port_forward_checks_the_address(address):
    with pytest.raises(ConfigurationError), portforward.forwarded(address, 1):
        pass


def fake_kubectl(tmp_path, monkeypatch, script: str) -> None:
    path = tmp_path / "kubectl"
    path.write_text(f"#!/bin/sh\n{script}\n")
    path.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")


def test_port_forward_reads_the_port_and_stops_the_child(tmp_path, monkeypatch):
    fake_kubectl(
        tmp_path,
        monkeypatch,
        f"echo $$ > {tmp_path}/pid; echo 'Forwarding from 127.0.0.1:4321 -> 80'; exec sleep 30",
    )
    with portforward.forwarded("k8s://ns/svc:80", 5) as address:
        assert address == "http://127.0.0.1:4321"
        pid = int((tmp_path / "pid").read_text())
    with pytest.raises(ProcessLookupError):
        __import__("os").kill(pid, 0)


def test_port_forward_reports_what_kubectl_said(tmp_path, monkeypatch):
    fake_kubectl(tmp_path, monkeypatch, "echo 'error: services not found'; exit 1")
    with (
        pytest.raises(TransientError, match="services not found"),
        portforward.forwarded("k8s://ns/svc:80", 5),
    ):
        pass


def test_port_forward_without_kubectl(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    with (
        pytest.raises(ConfigurationError, match="not installed"),
        portforward.forwarded("k8s://ns/svc:80", 5),
    ):
        pass


# ------------------------------------------------------------------------ mcp


def talk(app, *calls: tuple[str, dict]):
    async def session():
        async with Client(create_mcp_server(app)) as client:
            tools = await client.list_tools()
            results = [await client.call_tool(name, arguments) for name, arguments in calls]
            return tools.tools, results

    return anyio.run(session)


@pytest.fixture
def local(tmp_path, clock, fake, parts):
    def make(**environ):
        built = app_for(tmp_path, clock, environ)
        return replace(built, provider=lambda _name: fake.provider(**parts))

    return make


def test_mcp_only_reads_by_default(local):
    app = local()
    issue(app, "digicert", IssueRequest("a.example"))
    tools, results = talk(
        app,
        ("list_providers", {}),
        ("list_certificates", {"provider": "digicert", "expiring_within_days": 1}),
        ("describe_certificate", {"provider": "digicert", "certificate_id": "7"}),
        ("managed_certificates", {}),
        ("renewal_plan", {}),
        ("open_certificate_requests", {}),
        ("renewal_history", {"name": "a.example"}),
    )
    assert all(tool.annotations.read_only_hint for tool in tools)
    assert not any(result.is_error for result in results)
    text = json.dumps([result.model_dump(mode="json") for result in results])
    assert "a.example" in text
    assert "PRIVATE KEY" not in text


def test_mcp_changes_need_permission(local, fake):
    app = local(CM_MCP_ALLOW_CHANGES="true")
    tools, results = talk(
        app,
        ("issue_certificate", {"provider": "digicert", "common_name": "b.example"}),
        ("renew_due_certificates", {"providers": ["digicert"]}),
        ("revoke_certificate", {"provider": "digicert", "certificate_id": "7"}),
    )
    assert {tool.name for tool in tools if tool.annotations.destructive_hint} == {
        "revoke_certificate"
    }
    assert not any(result.is_error for result in results)
    assert "PRIVATE KEY" not in str(results)
    assert len(fake.submissions) == 1


def test_mcp_reports_errors_to_the_assistant(local, parts):
    parts.update(list_certificates=None, describe=None, revoke=None)
    app = local(CM_MCP_ALLOW_CHANGES="true")
    arguments = {"provider": "digicert", "certificate_id": "7"}
    _, results = talk(
        app,
        ("list_certificates", {"provider": "digicert"}),
        ("describe_certificate", arguments),
        ("revoke_certificate", arguments),
    )
    assert all(result.is_error for result in results)
    assert InputError.__name__ in str(results)

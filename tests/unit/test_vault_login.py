"""Vault logins that need an outside party, checked at the HTTP level."""

from __future__ import annotations

import base64
import json
import logging

import pytest
import responses

from certmesh.errors import AuthenticationError, ConfigurationError, ConflictError, TransientError
from certmesh.resilience import make_upstream
from certmesh.state import vault_store
from certmesh.vault import kv_read, kv_write, make_vault_send, server_facts
from tests.helpers import settings_for

URL = "https://vault.example"


@pytest.fixture
def connect(tmp_path, clock):
    def make(secrets: dict[str, str] | None = None, **environ: str):
        settings = settings_for(tmp_path, {"CM_VAULT_URL": URL, **environ})
        send = make_vault_send(
            settings.vault,
            settings.http,
            lambda name: (secrets or {}).get(name, ""),
            lambda name: make_upstream(name, settings.resilience, clock.runtime()),
            "eu-west-2",
        )
        return send, settings.vault

    return make


def allow_login(path: str, **auth: object) -> None:
    responses.post(f"{URL}/v1/auth/{path}", json={"auth": {"client_token": "t", **auth}})
    responses.get(f"{URL}/v1/secret/data/x", json={"data": {"data": {"a": 1}}})


@responses.activate
def test_the_audit_trail_knows_role_and_server(tmp_path, clock, connect):
    allow_login("approle/login", metadata={"role_name": "renewer"})
    roles = []
    settings = settings_for(tmp_path, {"CM_VAULT_URL": URL})
    upstream = make_upstream("vault", settings.resilience, clock.runtime())
    secrets = {"CM_VAULT_ROLE_ID": "r", "CM_VAULT_SECRET_ID": "s"}
    send = make_vault_send(
        settings.vault,
        settings.http,
        lambda name: secrets.get(name, ""),
        lambda _name: upstream,
        "",
        signed_in=roles.append,
    )
    kv_read(send, settings.vault, "x")
    assert roles == ["approle:approle:renewer"]
    health = f"{URL}/v1/sys/health"
    responses.get(health, json={"version": "1.21.0", "cluster_name": "c"})
    facts = server_facts(settings.vault, settings.http, upstream)
    assert facts == {"vault_version": "1.21.0", "vault_cluster": "c"}
    responses.replace(responses.GET, health, status=403)
    refused = server_facts(settings.vault, settings.http, upstream)
    assert refused == {"vault_version": "unknown"}


@responses.activate
def test_ldap(connect):
    allow_login("ldap/login/svc%2Fa", lease_duration=60)
    send, settings = connect(
        {"CM_VAULT_USERNAME": "svc/a", "CM_VAULT_PASSWORD": "p"},
        CM_VAULT_AUTH_METHOD="ldap",
        CM_VAULT_NAMESPACE="team",
    )
    assert kv_read(send, settings, "x") == ({"a": 1}, "")
    assert json.loads(responses.calls[0].request.body) == {"password": "p"}
    assert responses.calls[1].request.headers["X-Vault-Token"] == "t"
    assert {call.request.headers["X-Vault-Namespace"] for call in responses.calls} == {"team"}


@responses.activate
def test_the_user_name_stays_out_of_logs_and_errors(connect, caplog):
    responses.post(f"{URL}/v1/auth/ldap/login/svc-account", status=503)
    send, settings = connect(
        {"CM_VAULT_USERNAME": "svc-account", "CM_VAULT_PASSWORD": "p"}, CM_VAULT_AUTH_METHOD="ldap"
    )
    with caplog.at_level(logging.DEBUG, "certmesh"), pytest.raises(TransientError) as caught:
        kv_read(send, settings, "x")
    logged = " ".join(str(vars(record)) for record in caplog.records)
    assert "/v1/auth/ldap/login/<username>" in logged
    assert "svc-account" not in logged + str(caught.value)


@responses.activate
def test_kubernetes(connect, tmp_path):
    token = tmp_path / "token"
    token.write_text("jwt\n")
    allow_login("cluster/login")
    environ = {
        "CM_VAULT_AUTH_METHOD": "kubernetes",
        "CM_VAULT_AUTH_MOUNT": "cluster",
        "CM_VAULT_AUTH_ROLE": "certmesh",
        "CM_VAULT_KUBERNETES_TOKEN_PATH": str(token),
    }
    send, settings = connect(**environ)
    kv_read(send, settings, "x")
    assert json.loads(responses.calls[0].request.body) == {"role": "certmesh", "jwt": "jwt"}
    send, settings = connect(**environ | {"CM_VAULT_KUBERNETES_TOKEN_PATH": "/absent"})
    with pytest.raises(ConfigurationError, match="/absent"):
        kv_read(send, settings, "x")


@responses.activate
def test_aws_identity(connect):
    """What an ECS task uses: no stored secret at all."""
    allow_login("aws/login")
    send, settings = connect(
        CM_VAULT_AUTH_METHOD="aws_iam",
        CM_VAULT_AUTH_ROLE="task",
        CM_VAULT_AWS_IAM_SERVER_ID="vault.example",
    )
    kv_read(send, settings, "x")
    body = json.loads(responses.calls[0].request.body)
    assert base64.b64decode(body["iam_request_url"]) == b"https://sts.eu-west-2.amazonaws.com/"
    headers = json.loads(base64.b64decode(body["iam_request_headers"]))
    assert "x-vault-aws-iam-server-id" in headers["Authorization"].lower()


def test_aws_identity_without_credentials(connect, monkeypatch, tmp_path):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    monkeypatch.setenv("HOME", str(tmp_path))
    send, settings = connect(CM_VAULT_AUTH_METHOD="aws_iam", CM_VAULT_AUTH_ROLE="task")
    with pytest.raises(AuthenticationError, match="no AWS credentials"):
        kv_read(send, settings, "x")


@pytest.mark.parametrize(
    ("method", "message"),
    [("token", "CM_VAULT_TOKEN"), ("approle", "CM_VAULT_ROLE_ID"), ("kubernetes", "auth_role")],
)
def test_missing_settings(connect, method, message):
    send, settings = connect(CM_VAULT_AUTH_METHOD=method)
    with pytest.raises(ConfigurationError, match=message):
        kv_read(send, settings, "x")
    with pytest.raises(ConfigurationError, match="CM_VAULT_URL"):
        connect(CM_VAULT_URL="")


@responses.activate
def test_login_without_a_token(connect):
    responses.post(f"{URL}/v1/auth/approle/login", json={})
    send, settings = connect({"CM_VAULT_ROLE_ID": "r", "CM_VAULT_SECRET_ID": "s"})
    with pytest.raises(AuthenticationError, match="no token"):
        kv_read(send, settings, "x")


@responses.activate
def test_key_value_version_one(connect):
    responses.post(f"{URL}/v1/secret/x", status=204)
    responses.get(f"{URL}/v1/secret/x", json={"data": {"a": 1}})
    send, settings = connect(
        {"CM_VAULT_TOKEN": "t"}, CM_VAULT_AUTH_METHOD="token", CM_VAULT_KV_VERSION="1"
    )
    assert kv_write(send, settings, "x", {"a": 1}) == ""
    assert kv_read(send, settings, "x") == ({"a": 1}, "")
    with pytest.raises(ConfigurationError, match="version 2"):
        vault_store(send, settings, "state")


@responses.activate
def test_a_lost_answer_to_a_write_is_not_a_conflict(connect):
    path = f"{URL}/v1/secret/data/x"
    responses.post(path, status=503)
    responses.post(path, status=400, json={"errors": ["check-and-set parameter did not match"]})
    responses.get(path, json={"data": {"data": {"a": 1}, "metadata": {"version": 4}}})
    send, settings = connect({"CM_VAULT_TOKEN": "t"}, CM_VAULT_AUTH_METHOD="token")
    assert kv_write(send, settings, "x", {"a": 1}, expected="3") == "4"
    responses.post(path, status=400, json={"errors": ["check-and-set parameter did not match"]})
    with pytest.raises(ConflictError):
        kv_write(send, settings, "x", {"a": 2}, expected="3")

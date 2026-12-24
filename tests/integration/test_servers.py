"""certmesh against real Vault and Pebble servers."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from moto import mock_aws

from certmesh.app import App, open_app
from certmesh.aws import make_aws_call
from certmesh.config import load_settings
from certmesh.crypto import build_csr, bundle_from_pem, generate_key
from certmesh.errors import (
    AuthenticationError,
    ConflictError,
    NotFoundError,
    RejectedError,
)
from certmesh.models import CertificateQuery, IssueRequest
from certmesh.providers.acme import dns_challenge
from certmesh.renewal import inventory, issue, renew
from certmesh.resilience import make_upstream, system_runtime
from tests.helpers import settings_for
from tests.integration.conftest import VAULT_TOKEN, Acme, Vault

pytestmark = pytest.mark.integration


def open_with(tmp_path: Path, **environ: str) -> App:
    base = {
        "CM_STATE_FILESYSTEM_PATH": str(tmp_path / "state"),
        "CM_OUTPUT_FILESYSTEM_PATH": str(tmp_path / "out"),
        "CM_ISSUANCE_KEY_TYPE": "ec-p256",
        "CM_ISSUANCE_POLL_INTERVAL_SECONDS": "0.1",
        "CM_ISSUANCE_MAX_WAIT_SECONDS": "30",
    }
    env = base | environ
    return open_app(load_settings(environ=env), environ=env)


@pytest.fixture
def on_vault(tmp_path, vault: Vault) -> App:
    """Keys, state and authority all live in Vault. This is what a container uses."""
    return open_with(
        tmp_path,
        CM_PROVIDERS_ENABLED="vault-pki",
        CM_VAULT_URL=vault.url,
        CM_VAULT_AUTH_METHOD="token",
        CM_VAULT_TOKEN=VAULT_TOKEN,
        CM_VAULT_PKI_ROLE="web",
        CM_STATE_BACKEND="vault",
        CM_STATE_VAULT_PATH=f"certmesh/{tmp_path.name}/state",
        CM_OUTPUT_DESTINATIONS="vault",
        CM_OUTPUT_VAULT_PATH=f"certmesh/{tmp_path.name}/certs/{{name}}",
    )


def test_a_container_needs_no_disk(on_vault: App, vault: Vault, tmp_path: Path, caplog):
    caplog.set_level("INFO", "certmesh.audit")
    issued = issue(on_vault, "vault-pki", IssueRequest("a.example", ("b.example",)))
    stored = vault.call("GET", f"secret/data/certmesh/{tmp_path.name}/certs/a.example")
    assert stored["data"]["data"]["private_key"] == issued.bundle.private_key_pem
    assert issued.bundle.sans == ("a.example", "b.example")
    [delivered] = [item for item in caplog.records if item.name == "certmesh.audit"]
    assert (delivered.event, delivered.vault_role) == ("certificate_delivered", "token")
    assert delivered.vault_version[0].isdigit()
    report = renew(on_vault, only=["a.example"], force=True)
    assert [item.outcome for item in report.items] == ["renewed"]
    [managed] = inventory(on_vault.store())
    assert managed.reference != issued.reference
    assert not (tmp_path / "state").exists()
    assert not (tmp_path / "out").exists()


def test_vault_pki_life_cycle(on_vault: App):
    issued = issue(on_vault, "vault-pki", IssueRequest("c.example"))
    provider = on_vault.provider("vault-pki")
    found = list(provider.list_certificates(CertificateQuery("c.example", "issued")))
    assert [item.id for item in found] == [issued.certificate_id]
    assert "BEGIN CERTIFICATE" in provider.download(issued.certificate_id)
    provider.revoke(issued.certificate_id, "superseded", "")
    assert provider.describe(issued.certificate_id).status == "revoked"
    for act in (provider.describe, lambda item: provider.revoke(item, "superseded", "")):
        with pytest.raises(NotFoundError):
            act("11:22:33:44")


def test_vault_store_keeps_its_promises(on_vault: App):
    store = on_vault.store()
    version = store.write("lease/x", {"n": 1}, None)
    with pytest.raises(ConflictError):
        store.write("lease/x", {"n": 2}, None)
    assert store.write("lease/x", {"n": 1}, None) == version  # a repeated attempt is not a loss
    newer = store.write("lease/x", {"n": 2}, version)
    assert store.read("lease/x") == ({"n": 2}, newer)
    assert store.keys("lease") == ["lease/x"]
    store.delete("lease/x")
    assert store.read("lease/x") is None
    assert store.keys("lease") == []
    store.check()
    on_vault.destinations()[0].check()


def test_approle_login_and_a_revoked_token(tmp_path, vault: Vault):
    role = vault.call("GET", "auth/approle/role/app/role-id")["data"]["role_id"]
    secret = vault.call("POST", "auth/approle/role/app/secret-id")["data"]["secret_id"]
    environ = {
        "CM_VAULT_URL": vault.url,
        "CM_VAULT_AUTH_METHOD": "approle",
        "CM_VAULT_ROLE_ID": role,
        "CM_STATE_BACKEND": "vault",
        "CM_STATE_VAULT_PATH": "certmesh/approle",
    }
    store = open_with(tmp_path, CM_VAULT_SECRET_ID=secret, **environ).store()
    store.write("inventory/a", {"n": 1}, None)
    for accessor in vault.call("LIST", "auth/token/accessors")["data"]["keys"]:
        found = vault.call("POST", "auth/token/lookup-accessor", accessor=accessor)["data"]
        if found["path"] == "auth/approle/login":
            vault.call("POST", "auth/token/revoke-accessor", accessor=accessor)
    assert store.read("inventory/a")[0] == {"n": 1}  # it logged in again by itself
    wrong = open_with(tmp_path, CM_VAULT_SECRET_ID="nonsense", **environ)
    with pytest.raises(AuthenticationError):
        wrong.store().read("inventory/a")


def acme_app(tmp_path: Path, acme: Acme, **environ: str) -> App:
    base = {
        "CM_PROVIDERS_ENABLED": "acme",
        "CM_ACME_DIRECTORY_URL": acme.directory_url,
        "CM_ACME_CA_BUNDLE": acme.ca_bundle,
        "CM_ACME_TERMS_ACCEPTED": "true",
        "CM_ACME_WEBROOT": str(acme.webroot),
    }
    return open_with(tmp_path, **base | environ)


@pytest.mark.parametrize("acme", ["0"], indirect=True)
def test_acme_with_real_validation(tmp_path, acme: Acme):
    app = acme_app(tmp_path, acme, CM_ACME_CONTACT_EMAIL="ops@example.com")
    issued = issue(app, "acme", IssueRequest("localhost"))
    assert issued.bundle.sans == ("localhost",)
    assert issued.bundle.chain_pem
    assert list((acme.webroot / ".well-known" / "acme-challenge").iterdir()) == []
    provider = app.provider("acme")
    assert bundle_from_pem(provider.download(issued.certificate_id)).serial == issued.bundle.serial
    provider.revoke(issued.certificate_id, "superseded", "")
    provider.revoke(issued.certificate_id, "superseded", "")  # repeating it is harmless


@pytest.mark.parametrize("acme", ["0"], indirect=True)
def test_acme_explains_a_failed_validation(tmp_path, acme: Acme):
    app = acme_app(tmp_path, acme, CM_ACME_WEBROOT=str(tmp_path / "elsewhere"))
    with pytest.raises(RejectedError, match="localhost"):
        issue(app, "acme", IssueRequest("localhost"))


@pytest.mark.parametrize("acme", ["1"], indirect=True)
def test_acme_wildcards_through_route53(tmp_path, acme: Acme):
    with mock_aws():
        runtime = system_runtime()
        settings = settings_for(tmp_path)
        upstream = make_upstream("route53", settings.resilience, runtime)
        call = make_aws_call("route53", "eu-west-2", settings.http, upstream)
        zone = call("create_hosted_zone", Name="example.com", CallerReference="1")
        zone_id = zone["HostedZone"]["Id"].removeprefix("/hostedzone/")
        challenge = dns_challenge(call, zone_id, 0, runtime.sleep)
        challenge.publish("example.com", "t", "one")
        challenge.publish("example.com", "t", "two")
        challenge.publish("example.com", "t", "two")

        def texts() -> int:
            records = call("list_resource_record_sets", HostedZoneId=zone_id)
            return sum(
                len(entry["ResourceRecords"])
                for entry in records["ResourceRecordSets"]
                if entry["Type"] == "TXT"
            )

        assert texts() == 2
        challenge.remove("example.com", "t", "one")
        challenge.remove("example.com", "t", "one")
        assert texts() == 1
        challenge.remove("example.com", "t", "two")
        app = acme_app(
            tmp_path,
            acme,
            CM_ACME_CHALLENGE="dns-01",
            CM_ACME_HOSTED_ZONE_ID=zone_id,
            CM_ACME_DNS_PROPAGATION_SECONDS="0",
        )
        # Pebble issues at once, and refuses every fifth nonce.
        issued = issue(app, "acme", IssueRequest("*.example.com", ("example.com",)))
        assert set(issued.bundle.sans) == {"*.example.com", "example.com"}
        assert issued.bundle.not_after - issued.bundle.not_before > timedelta(days=1)
        assert texts() == 0


@pytest.mark.parametrize("acme", ["1"], indirect=True)
def test_acme_orders_survive_a_restart(tmp_path, acme: Acme):
    first = acme_app(tmp_path, acme).provider("acme")
    wanted = IssueRequest("a.example")
    csr = build_csr(
        generate_key("ec-p256"), "a.example", (), load_settings(environ={}).issuance.subject
    )
    reference = first.submit(csr, wanted).reference
    second = acme_app(tmp_path, acme).provider("acme")  # the same account key, a new process
    for _ in range(50):
        found = second.poll(reference, csr)
        if found.state == "issued":
            break
        system_runtime().sleep(0.1)
    assert bundle_from_pem(found.pem).common_name in {"a.example", ""}

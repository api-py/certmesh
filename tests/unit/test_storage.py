"""Files, record stores and destinations."""

from __future__ import annotations

import json
import os
import stat
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from moto import mock_aws

from certmesh import audit, delivery
from certmesh.aws import make_aws_call
from certmesh.crypto import build_csr, bundle_for_csr, generate_key, key_to_pem
from certmesh.delivery import (
    Destination,
    deliver,
    filesystem_destination,
    secrets_manager_destination,
    vault_destination,
)
from certmesh.errors import (
    ConfigurationError,
    ConflictError,
    DeliveryError,
    InputError,
    TransientError,
)
from certmesh.files import safe_name, write_atomic
from certmesh.resilience import make_upstream
from certmesh.state import filesystem_store, lease, secrets_manager_store
from tests.helpers import Authority, Clock, settings_for


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def secrets_call(tmp_path, clock: Clock):
    settings = settings_for(tmp_path)
    with mock_aws():
        upstream = make_upstream("sm", settings.resilience, clock.runtime())
        yield make_aws_call("secretsmanager", "eu-west-2", settings.http, upstream)


@pytest.fixture(params=["filesystem", "secrets_manager"])
def store(request, tmp_path, secrets_call):
    if request.param == "filesystem":
        return filesystem_store(tmp_path / "state")
    return secrets_manager_store(secrets_call, "certmesh/state")


@pytest.fixture
def make_bundle(tmp_path, authority: Authority):
    def make(**options):
        key = generate_key("ec-p256")
        csr = build_csr(key, "api.example.com", (), settings_for(tmp_path).issuance.subject)
        return bundle_for_csr(authority.bundle(csr, **options), csr, key_to_pem(key))

    return make


# ---------------------------------------------------------------------- files


def test_files_are_private_even_when_they_existed(tmp_path: Path):
    path = tmp_path / "new" / "key.pem"
    write_atomic(path, "one")
    assert (mode(path), mode(path.parent)) == (0o600, 0o700)
    path.chmod(0o644)
    write_atomic(path, "two")
    assert (path.read_text(), mode(path)) == ("two", 0o600)


@pytest.mark.parametrize("step", ["open", "fsync", "replace"])
def test_a_crash_leaves_the_old_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str):
    path = tmp_path / "key.pem"
    write_atomic(path, "old")

    def fail(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(os, step, fail)
        with pytest.raises(DeliveryError, match="No space left"):
            write_atomic(path, "new")
    assert path.read_text() == "old"
    assert [item.name for item in tmp_path.iterdir()] == ["key.pem"]


@given(st.text(min_size=1, max_size=300))
def test_names_never_escape_their_directory(value: str):
    try:
        name = safe_name(value)
    except InputError:
        return
    assert "/" not in name
    assert not name.startswith(".")
    assert 0 < len(name) <= 200


def test_wildcards_get_a_readable_name():
    assert safe_name("*.Example.com") == "wildcard.example.com"


# --------------------------------------------------------------------- stores


def test_records_round_trip(store):
    assert store.read("pending/a") is None
    store.write("pending/a", {"x": 1}, None)
    store.write("pending/b", {"x": 2}, None)
    store.write("inventory/a", {"x": 3}, None)
    assert store.read("pending/a")[0] == {"x": 1}
    assert store.keys("pending") == ["pending/a", "pending/b"]
    store.delete("pending/a")
    assert store.keys("pending") == ["pending/b"]
    store.check()


def test_only_one_writer_wins(store):
    version = store.write("lease/renew", {"n": 1}, None)
    with pytest.raises(ConflictError):
        store.write("lease/renew", {"n": 2}, None)
    newer = store.write("lease/renew", {"n": 2}, version)
    with pytest.raises(ConflictError):
        store.write("lease/renew", {"n": 3}, version)
    assert store.read("lease/renew") == ({"n": 2}, newer)


def test_one_winner_among_many_threads(tmp_path: Path):
    store = filesystem_store(tmp_path)
    wins, barrier = [], threading.Barrier(8)

    def create(number: int) -> None:
        barrier.wait()
        try:
            store.write("lease/renew", {"n": number}, None)
            wins.append(number)
        except ConflictError:
            pass

    threads = [threading.Thread(target=create, args=(number,)) for number in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(wins) == 1


def test_lease_excludes_expires_and_is_released(store, clock: Clock):
    now = clock.runtime().now
    with lease(store, now, 60), pytest.raises(ConflictError, match="holds the lease"):
        with lease(store, now, 60):
            pass
    with lease(store, now, 60):
        pass
    with lease(store, now, 60):  # this holder hangs beyond its time
        clock.seconds += 61
        with lease(store, now, 60):
            pass


# --------------------------------------------------------------- destinations


def test_files_switch_together(tmp_path: Path, make_bundle, clock: Clock):
    target = filesystem_destination(tmp_path, keep_versions=1)
    target.check()
    for days in range(4):
        bundle = make_bundle(start=clock.runtime().now() + timedelta(days=days))
        target.write("digicert", "api", bundle)
        current = tmp_path / "api" / "current"
        assert (current / "private_key.pem").read_text() == bundle.private_key_pem
        assert (current / "fullchain.pem").read_text().startswith(bundle.certificate_pem)
        assert mode(current / "private_key.pem") == 0o600
    assert len(list((tmp_path / "api" / "versions").iterdir())) == 2


def test_a_failed_write_keeps_the_previous_version(tmp_path, make_bundle, monkeypatch):
    target = filesystem_destination(tmp_path, keep_versions=1)
    first = make_bundle()
    target.write("digicert", "api", first)
    real = os.replace

    def fail_on_key(source, destination):
        if str(destination).endswith("private_key.pem"):
            raise OSError(5, "Input/output error")
        real(source, destination)

    monkeypatch.setattr(os, "replace", fail_on_key)
    with pytest.raises(DeliveryError):
        target.write("digicert", "api", make_bundle())
    current = tmp_path / "api" / "current"
    assert (current / "certificate.pem").read_text() == first.certificate_pem
    assert (current / "private_key.pem").read_text() == first.private_key_pem


def test_secrets_manager_destination(secrets_call, make_bundle):
    target = secrets_manager_destination(secrets_call, "certs")
    target.check()
    for _ in range(2):
        bundle = make_bundle()
        assert target.write("digicert", "api", bundle) == "certs/api"
        target.write("digicert", "api", bundle)  # repeating it is harmless
        stored = json.loads(secrets_call("get_secret_value", SecretId="certs/api")["SecretString"])
        assert stored["private_key"] == bundle.private_key_pem


@pytest.fixture
def kv(monkeypatch):
    """A Vault key value engine in a dictionary."""
    held: dict[str, dict] = {}
    monkeypatch.setattr(
        delivery, "kv_write", lambda _s, _v, path, value: held.update({path: value})
    )
    monkeypatch.setattr(delivery, "kv_read", lambda _s, _v, path: (held[path], "1"))
    monkeypatch.setattr(delivery, "kv_list", lambda _s, _v, path: held.setdefault("listed", path))
    return held


def test_vault_paths_and_fields(tmp_path, make_bundle, kv):
    settings = settings_for(
        tmp_path,
        {
            "CM_OUTPUT_VAULT_PATH": "certs/{provider}/{year}/{month}/{name}",
            "CM_OUTPUT_VAULT_PATHS_VAULT_PKI": "internal/{date}/{name}",
            "CM_OUTPUT_VAULT_FIELDS_FULLCHAIN": "full_chain",
        },
    )
    fields = settings.output.vault_fields.model_copy(update={"chain": ""})
    output = settings.output.model_copy(update={"vault_fields": fields})
    target = vault_destination(lambda *_a, **_o: None, settings.vault, output)
    target.check()
    assert kv.pop("listed") == "certs"
    assert target.write("acm", "a", make_bundle()) == "secret/certs/acm/2026/12/a"
    assert target.write("vault-pki", "a", make_bundle()) == "secret/internal/2026-12-01/a"
    stored = kv["certs/acm/2026/12/a"]
    assert "full_chain" in stored
    assert {"chain", "fullchain", ""}.isdisjoint(stored)


@pytest.mark.parametrize(
    "path",
    [
        "certs",
        "certs/{nme}/{name}",
        "certs//{name}",
        "/certs/{name}",
        "certs/../{name}",
        "a b/{name}",
        "certs/{name",
        "{name}/{name.__class__}",
    ],
)
def test_vault_paths_that_cannot_work(tmp_path, path):
    with pytest.raises(ConfigurationError, match="vault_path"):
        settings_for(tmp_path, {"CM_OUTPUT_VAULT_PATH": path})


def test_two_vault_fields_need_two_names(tmp_path):
    with pytest.raises(ConfigurationError, match="same name"):
        settings_for(tmp_path, {"CM_OUTPUT_VAULT_FIELDS_SERIAL": "chain"})


def test_deliveries_leave_an_audit_trail_without_secrets(make_bundle, caplog):
    def broken(_provider, _name, _bundle):
        raise TransientError("down")

    bundle = make_bundle()
    caplog.set_level("INFO", "certmesh.audit")
    places = (
        Destination("good", lambda: None, lambda *_: "here", lambda: {"vault_role": "x"}),
        Destination("bad", lambda: None, broken),
    )
    with audit.acting(audit.Actor("api", "u-1", "Ann\nBob")):
        deliver(places, "any", "acm", "a.example", bundle)
    good, bad = [item for item in caplog.records if item.name == "certmesh.audit"]
    assert (good.event, good.location, good.vault_role) == ("certificate_delivered", "here", "x")
    assert (good.source, good.user, good.user_name) == ("api", "u-1", "Ann Bob")
    assert (bad.event, bad.levelname, bad.reason) == ("delivery_failed", "WARNING", "down")
    assert "PRIVATE KEY" not in str([vars(item) for item in (good, bad)])


def test_policies(make_bundle):
    def broken(_provider, _name, _bundle):
        raise TransientError("down")

    good = Destination("good", lambda: None, lambda _provider, _name, _bundle: "here")
    bad = Destination("bad", lambda: None, broken)
    assert deliver((bad, good), "any", "digicert", "api", make_bundle()) == {"good": "here"}
    with pytest.raises(DeliveryError, match="bad: down"):
        deliver((good, bad), "all", "digicert", "api", make_bundle())
    with pytest.raises(DeliveryError):
        deliver((bad,), "any", "digicert", "api", make_bundle())

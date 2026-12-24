from __future__ import annotations

import logging
from pathlib import Path

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from certmesh.config import (
    ENV_KEYS,
    FALSE_WORDS,
    TRUE_WORDS,
    default_text,
    load_settings,
    read_secret,
    schema_keys,
)
from certmesh.errors import ConfigurationError


def leaves(node: dict, prefix: tuple[str, ...] = ()) -> set[tuple[str, ...]]:
    found: set[tuple[str, ...]] = set()
    for key, value in node.items():
        path = (*prefix, key)
        found |= leaves(value, path) if isinstance(value, dict) else {path}
    return found


def test_defaults_and_schema_name_the_same_settings():
    assert leaves(yaml.safe_load(default_text())) == {path for path, _ in schema_keys()}


def test_every_setting_has_its_own_variable():
    assert len(ENV_KEYS) == len(list(schema_keys()))


def test_layers_override_each_other(tmp_path: Path):
    path = tmp_path / "own.yaml"
    path.write_text("venafi: {read_timeout_seconds: 90}\nresilience: {max_attempts: 7}\n")
    settings = load_settings(path, {"CM_VENAFI_READ_TIMEOUT_SECONDS": "240"})
    assert settings.venafi.read_timeout_seconds == 240
    assert settings.resilience.max_attempts == 7
    assert settings.http.read_timeout_seconds == 30


def test_file_from_the_environment(tmp_path: Path):
    path = tmp_path / "own.yaml"
    path.write_text("aws: {region: eu-west-1}")
    assert load_settings(environ={"CM_CONFIG_FILE": str(path)}).aws.region == "eu-west-1"


@given(st.text(max_size=12))
def test_tls_verification_never_fails_open(word: str):
    try:
        settings = load_settings(environ={"CM_VAULT_TLS_VERIFY": word})
    except ConfigurationError as exc:
        assert "CM_VAULT_TLS_VERIFY" in str(exc)
        return
    cleaned = word.strip().lower()
    assert settings.vault.tls_verify is (cleaned not in FALSE_WORDS)
    assert cleaned in TRUE_WORDS | FALSE_WORDS | {""}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CM_HTTP_READ_TIMEOUT_SECONDS", "3O"),
        ("CM_HTTP_READ_TIMEOUT_SECONDS", "-5"),
        ("CM_RESILIENCE_MAX_ATTEMPTS", "0"),
        ("CM_OUTPUT_DESTINATIONS", "filesystem,flopy"),
        ("CM_VAULT_KV_VERSION", "3"),
    ],
)
def test_bad_values_name_the_variable(name: str, value: str):
    with pytest.raises(ConfigurationError, match=name):
        load_settings(environ={name: value})


def test_unknown_key_in_a_file_gets_a_suggestion(tmp_path: Path):
    path = tmp_path / "own.yaml"
    path.write_text("vault: {tls_verfy: false}")
    with pytest.raises(ConfigurationError, match=r"did you mean vault\.tls_verify"):
        load_settings(path)


def test_unknown_variable_is_reported(caplog: pytest.LogCaptureFixture):
    with caplog.at_level(logging.WARNING):
        load_settings(environ={"CM_VAULT_TLS_VERFY": "false", "CM_VAULT_TOKEN": "x"})
    assert "Did you mean CM_VAULT_TLS_VERIFY" in caplog.text
    assert "CM_VAULT_TOKEN" not in caplog.text


@pytest.mark.parametrize("content", ["- a list", "a: [unclosed"])
def test_malformed_files(tmp_path: Path, content: str):
    path = tmp_path / "own.yaml"
    path.write_text(content)
    with pytest.raises(ConfigurationError):
        load_settings(path)


def test_missing_file():
    with pytest.raises(ConfigurationError, match="Cannot read"):
        load_settings("absent.yaml")


def test_empty_file_is_fine(tmp_path: Path):
    path = tmp_path / "own.yaml"
    path.write_text("")
    load_settings(path)


def test_secrets_come_from_variables_or_files(tmp_path: Path):
    path = tmp_path / "secret"
    path.write_text("from-file\n")
    assert read_secret("CM_VAULT_TOKEN", {"CM_VAULT_TOKEN_FILE": str(path)}) == "from-file"
    assert read_secret("CM_VAULT_TOKEN", {"CM_VAULT_TOKEN": "direct"}) == "direct"
    assert read_secret("CM_VAULT_TOKEN", {}) == ""
    with pytest.raises(ConfigurationError, match="CM_VAULT_TOKEN_FILE"):
        read_secret("CM_VAULT_TOKEN", {"CM_VAULT_TOKEN_FILE": "absent"})

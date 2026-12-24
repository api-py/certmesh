"""Logging, the shape of the package and the public interface."""

from __future__ import annotations

import ast
import io
import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

import certmesh
from certmesh.logs import configure_logging, redact, redact_fields
from tests.helpers import app_for, settings_for

SOURCE = Path(certmesh.__file__).parent
DATA_BASES = {"Exception", "Protocol", "Section", "BaseModel", "IntEnum"}


@pytest.fixture
def logged():
    stream = io.StringIO()

    def configure(tmp_path, kind: str) -> io.StringIO:
        settings = settings_for(tmp_path, {"CM_LOGGING_FORMAT": kind}).logging
        configure_logging(settings, stream)
        return stream

    return configure


def test_json_logs_carry_fields_and_no_secrets(tmp_path, logged):
    stream = logged(tmp_path, "json")
    try:
        raise ValueError("Bearer abc.def")
    except ValueError:
        logging.getLogger("certmesh.x").exception(
            "at https://user:pw@host", extra={"serial": "1", "api_key": "k"}
        )
    entry = json.loads(stream.getvalue())
    assert (entry["serial"], entry["api_key"]) == ("1", "[redacted]")
    assert "pw@" not in stream.getvalue()
    assert "abc.def" not in stream.getvalue()


def test_text_logs(tmp_path, logged):
    stream = logged(tmp_path, "text")
    logging.getLogger("certmesh").info("done", extra={"serial": "1"})
    assert stream.getvalue().rstrip().endswith("INFO done serial=1")


def test_a_value_cannot_forge_a_log_entry(tmp_path, logged):
    stream = logged(tmp_path, "text")
    logging.getLogger("certmesh").info(
        "revoked", extra={"certificate_id": "7\n2026 INFO fake\x1b[2J"}
    )
    assert len(stream.getvalue().splitlines()) == 1
    assert "\x1b" not in stream.getvalue()


def test_redaction():
    key = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    assert "abc" not in redact(key)
    assert redact_fields({"a": [{"password": "x", "user": "y"}]}) == {
        "a": [{"password": "[redacted]", "user": "y"}]
    }


def test_behaviour_lives_in_functions():
    """Classes hold data. Anything that does something is a function."""
    for path in SOURCE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if not isinstance(node, ast.ClassDef):
                continue
            decorated = any("dataclass" in ast.unparse(item) for item in node.decorator_list)
            bases = {ast.unparse(base) for base in node.bases}
            errors = all(base.endswith("Error") for base in bases) and bases
            assert decorated or errors or bases & DATA_BASES, f"{path.name}: {node.name}"


def test_no_module_is_too_long():
    assert max(len(path.read_text().splitlines()) for path in SOURCE.rglob("*.py")) < 700


def test_importing_is_cheap_and_silent():
    program = (
        "import certmesh, logging, sys;"
        "assert 'boto3' not in sys.modules and 'fastapi' not in sys.modules;"
        "certmesh.open_app;"
        "assert 'fastapi' not in sys.modules and not logging.getLogger().handlers"
    )
    subprocess.run([sys.executable, "-c", program], check=True)


def test_public_names_exist():
    for name in certmesh.__all__:
        assert getattr(certmesh, name) is not None
    with pytest.raises(AttributeError):
        certmesh.nothing  # noqa: B018


def test_providers_must_be_enabled(tmp_path, clock):
    app = app_for(tmp_path, clock, {"CM_PROVIDERS_ENABLED": "venafi"})
    with pytest.raises(certmesh.CertmeshError, match="CM_PROVIDERS_ENABLED"):
        app.provider("digicert")
    with pytest.raises(certmesh.CertmeshError, match="CM_VENAFI_BASE_URL"):
        app.provider("venafi")

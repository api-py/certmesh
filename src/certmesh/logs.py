"""Logging setup for the programs certmesh ships. The library never calls it."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any, TextIO

from certmesh.config import LoggingSection

STANDARD_FIELDS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
SECRET_KEY = re.compile(
    r"pass(word|phrase)|secret|token|api_?key|private_?key|credential|authorization", re.I
)
SECRET_VALUES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    re.compile(r"(?i)(?<=bearer )[\w.~+/=-]+"),
    re.compile(r"\bhv[sbr]\.[\w-]{20,}"),
    re.compile(
        r"(?i)(?<=[\"'])(?:access_token|refresh_token|password|secret_id|client_token)"
        r"[\"']\s*:\s*[\"'][^\"']+"
    ),
)


def redact(text: str) -> str:
    """Replace anything that looks like a secret."""
    for pattern in SECRET_VALUES:
        text = pattern.sub("[redacted]", text)
    return text


def redact_fields(value: Any) -> Any:
    """Replace secrets in nested data, by key name and by content."""
    if isinstance(value, dict):
        return {
            key: "[redacted]" if SECRET_KEY.search(str(key)) and item else redact_fields(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_fields(item) for item in value]
    return redact(value) if isinstance(value, str) else value


def configure_logging(settings: LoggingSection, stream: TextIO | None = None) -> None:
    """Send certmesh logs to standard error with every structured field."""
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.addFilter(_render_json if settings.format == "json" else _render_text)
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.WARNING)
    logging.getLogger("certmesh").setLevel(settings.level)
    logging.getLogger("certmesh.audit").setLevel(logging.INFO)  # complete at every level


def _fields(record: logging.LogRecord) -> dict[str, Any]:
    extra = {key: item for key, item in vars(record).items() if key not in STANDARD_FIELDS}
    fields: dict[str, Any] = redact_fields(extra)
    if record.exc_info:
        fields["exception"] = redact(logging.Formatter().formatException(record.exc_info))
    return fields


def _finish(record: logging.LogRecord, text: str) -> logging.LogRecord:
    rendered = logging.makeLogRecord(vars(record))
    rendered.msg, rendered.args, rendered.exc_info, rendered.exc_text = text, (), None, None
    return rendered


def _timestamp(record: logging.LogRecord) -> str:
    return datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds")


def _render_json(record: logging.LogRecord) -> logging.LogRecord:
    entry = {
        "timestamp": _timestamp(record),
        "level": record.levelname,
        "logger": record.name,
        "message": redact(record.getMessage()),
        **_fields(record),
    }
    return _finish(record, json.dumps(entry, default=str))


def _render_text(record: logging.LogRecord) -> logging.LogRecord:
    fields = _fields(record)
    trace = fields.pop("exception", "")
    shown = " ".join(f"{key}={_one_line(item)}" for key, item in fields.items())
    message = _one_line(redact(record.getMessage()))
    line = f"{_timestamp(record)} {record.levelname} {message} {shown}".rstrip()
    return _finish(record, f"{line}\n{trace}" if trace else line)


def _one_line(value: Any) -> str:
    """Escape control characters, so that a value cannot pretend to be another entry."""
    return CONTROL.sub(lambda found: f"\\x{ord(found[0]):02x}", str(value))

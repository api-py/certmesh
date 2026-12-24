"""Reading loosely specified provider responses."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any


def moment(value: object) -> datetime | None:
    """Parse an ISO 8601 date or time. Without a zone it counts as UTC."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def names(value: object) -> tuple[str, ...]:
    """A list of names, whether it arrives as a list or as one name."""
    if isinstance(value, str):
        return (value,) if value else ()
    return tuple(str(item) for item in value) if isinstance(value, Iterable) else ()


def section(body: dict[str, Any], key: str) -> dict[str, Any]:
    """A nested object, empty when it is missing."""
    value = body.get(key)
    return value if isinstance(value, dict) else {}


def matches(wanted: str, value: str) -> bool:
    """Case insensitive filter. An empty filter accepts everything."""
    return not wanted or wanted.lower() in value.lower()

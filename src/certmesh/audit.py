"""The audit trail: who did what to which certificate.

Every event is one structured line of the logger ``certmesh.audit``. It leaves
the process with the other logs, so a slow archive can never delay a renewal.
"""

from __future__ import annotations

import getpass
import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Any, Literal

logger = logging.getLogger("certmesh.audit")

Source = Literal["cli", "api", "mcp", "library"]


@dataclass(frozen=True, slots=True)
class Actor:
    """On whose behalf certmesh works. ``run`` links everything one renewal run does."""

    source: Source = "library"
    user: str = ""
    user_name: str = ""
    run: str = ""


_actor: ContextVar[Actor] = ContextVar("certmesh_actor", default=Actor())  # noqa: B039


def current() -> Actor:
    """The actor of this thread or request."""
    return _actor.get()


@contextmanager
def acting(actor: Actor) -> Iterator[None]:
    """Attribute everything inside to ``actor``."""
    token = _actor.set(actor)
    try:
        yield
    finally:
        _actor.reset(token)


def become(actor: Actor) -> None:
    """Attribute everything from now on to ``actor``. For programs with one user."""
    _actor.set(actor)


def in_run(run: str) -> Actor:
    """The current actor as part of a renewal run."""
    return replace(current(), run=run)


def local_user(source: Source) -> Actor:
    """The account this process runs under."""
    try:
        name = getpass.getuser()
    except (KeyError, OSError):  # a container without an entry for its user
        name = f"uid {os.getuid()}"
    return Actor(source, name, name)


def record(event: str, *, failed: bool = False, **fields: Any) -> None:
    """Write one event. Values come from callers, so they are kept on their line."""
    actor = current()
    who = {"source": actor.source, "user": actor.user, "user_name": actor.user_name}
    if actor.run:
        who["run"] = actor.run
    entry = {"event": event, **who, **fields}
    logger.log(
        logging.WARNING if failed else logging.INFO,
        "audit",
        extra={key: one_line(value) for key, value in entry.items()},
    )


def one_line(value: Any) -> Any:
    """Text without line breaks, whatever format the embedding program logs in."""
    if isinstance(value, str):
        return value.replace("\r", " ").replace("\n", " ")
    return value

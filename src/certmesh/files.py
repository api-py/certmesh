"""Files that are either complete or absent."""

from __future__ import annotations

import os
import re
import secrets
from contextlib import suppress
from pathlib import Path

from certmesh.errors import DeliveryError, InputError

FILE_MODE = 0o600
DIRECTORY_MODE = 0o700


def safe_name(value: str) -> str:
    """Turn a host name into a name that is safe in paths and secret names."""
    name = re.sub(r"[^a-z0-9._-]+", "-", value.lower().replace("*", "wildcard")).strip(".-")
    if not name:
        raise InputError(f"{value!r} cannot be used as a name")
    return name[:200]


def make_directory(path: Path, mode: int = DIRECTORY_MODE) -> None:
    """Create ``path`` and its parents, by default readable by the owner only."""
    if path.is_dir():
        return
    try:
        make_directory(path.parent, mode)
        path.mkdir(mode=DIRECTORY_MODE)
        path.chmod(mode)  # the process mask limits mkdir
    except FileExistsError:
        return  # somebody else was faster
    except OSError as exc:
        raise DeliveryError(f"cannot create {path}: {exc.strerror}") from exc


def write_atomic(path: Path, content: str) -> None:
    """Replace ``path`` in one step. A crash leaves the old or the new content."""
    make_directory(path.parent)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    except OSError as exc:
        raise DeliveryError(f"cannot write {path}: {exc.strerror}") from exc
    finally:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)


def point_to(link: Path, target: str) -> None:
    """Make ``link`` a symbolic link to ``target`` in one step."""
    temporary = link.with_name(f".{link.name}.{secrets.token_hex(8)}")
    try:
        temporary.symlink_to(target)
        os.replace(temporary, link)
        sync_directory(link.parent)
    except OSError as exc:
        raise DeliveryError(f"cannot update {link}: {exc.strerror}") from exc
    finally:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)


def sync_directory(path: Path) -> None:
    """Make renames inside ``path`` survive a power failure."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

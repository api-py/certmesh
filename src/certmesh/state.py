"""Small versioned records that outlive a process.

Pending requests, the inventory and the run lease all live here. Every backend
offers compare and swap, so two processes can never both win.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from certmesh.aws import AwsCall
from certmesh.config import VaultSection
from certmesh.errors import (
    CertmeshError,
    ConfigurationError,
    ConflictError,
    DeliveryError,
    NotFoundError,
    RejectedError,
    TransientError,
)
from certmesh.files import make_directory, write_atomic
from certmesh.transport import Send
from certmesh.vault import kv_delete, kv_list, kv_read, kv_write

logger = logging.getLogger(__name__)

Record = dict[str, Any]

LEASE_KEY = "lease/renew"
CANDIDATE_STAGE = "certmesh-candidate"
CURRENT_STAGE = "AWSCURRENT"


@dataclass(frozen=True, slots=True)
class Store:
    """Versioned records. ``write`` with version ``None`` creates and never overwrites."""

    read: Callable[[str], tuple[Record, str] | None]
    write: Callable[[str, Record, str | None], str]
    delete: Callable[[str], None]
    keys: Callable[[str], list[str]]
    check: Callable[[], object]


def filesystem_store(base: Path) -> Store:
    """Records as JSON files."""

    def path_of(key: str) -> Path:
        return base / f"{key}.json"

    def read(key: str) -> tuple[Record, str] | None:
        try:
            text = path_of(key).read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise DeliveryError(f"cannot read {path_of(key)}: {exc.strerror}") from exc
        return json.loads(text), _digest(text)

    @contextmanager
    def locked() -> Iterator[None]:
        make_directory(base)
        try:
            stream = (base / ".lock").open("a", encoding="utf-8")
        except OSError as exc:
            raise DeliveryError(f"cannot write to {base}: {exc.strerror}") from exc
        with stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            yield

    def write(key: str, value: Record, version: str | None) -> str:
        text = json.dumps(value, sort_keys=True)
        with locked():
            current = read(key)
            if (current[1] if current else None) != version:
                raise ConflictError(f"{key} was changed by another process")
            write_atomic(path_of(key), text)
        return _digest(text)

    def delete(key: str) -> None:
        with locked():
            path_of(key).unlink(missing_ok=True)

    def keys(prefix: str) -> list[str]:
        found = (base / prefix).glob("*.json")
        return sorted(f"{prefix}/{path.name.removesuffix('.json')}" for path in found)

    def check() -> None:
        with locked():
            write_atomic(base / ".check", "")

    return Store(read, write, delete, keys, check)


def vault_store(send: Send, settings: VaultSection, base: str) -> Store:
    """Records in a Vault KV version 2 engine."""
    if settings.kv_version != 2:
        raise ConfigurationError("state.backend vault needs a KV version 2 engine")

    def read(key: str) -> tuple[Record, str] | None:
        found = kv_read(send, settings, f"{base}/{key}")
        return (json.loads(found[0]["record"]), found[1]) if found and found[0] else None

    def write(key: str, value: Record, version: str | None) -> str:
        body = {"record": json.dumps(value, sort_keys=True)}
        return kv_write(send, settings, f"{base}/{key}", body, expected=version or "0")

    return Store(
        read=read,
        write=write,
        delete=lambda key: kv_delete(send, settings, f"{base}/{key}"),
        keys=lambda prefix: [
            f"{prefix}/{name}" for name in kv_list(send, settings, f"{base}/{prefix}")
        ],
        check=lambda: kv_list(send, settings, base),
    )


def secrets_manager_store(call: AwsCall, base: str) -> Store:
    """Records in AWS Secrets Manager.

    The service has no conditional write. Moving the current label away from a
    named version is conditional though, and that is what ``write`` uses.
    """

    def name_of(key: str) -> str:
        return f"{base}/{key}"

    def read(key: str) -> tuple[Record, str] | None:
        try:
            found = call("get_secret_value", SecretId=name_of(key), VersionStage=CURRENT_STAGE)
        except NotFoundError:
            return None
        except RejectedError as exc:
            if exc.code == "InvalidRequestException":  # scheduled for deletion
                return None
            raise
        return json.loads(found["SecretString"]), found["VersionId"]

    def create(key: str, text: str) -> str:
        try:
            created = call(
                "create_secret",
                Name=name_of(key),
                SecretString=text,
                ClientRequestToken=str(uuid4()),
            )
        except RejectedError as exc:
            if exc.code == "ResourceExistsException":
                raise ConflictError(f"{key} was created by another process") from exc
            if exc.code == "InvalidRequestException":
                raise TransientError(f"{key} is still being deleted, try again later") from exc
            raise
        return str(created["VersionId"])

    def write(key: str, value: Record, version: str | None) -> str:
        text = json.dumps(value, sort_keys=True)
        if version is None:
            return create(key, text)
        candidate = str(uuid4())
        call(
            "put_secret_value",
            SecretId=name_of(key),
            SecretString=text,
            ClientRequestToken=candidate,
            VersionStages=[CANDIDATE_STAGE],
        )
        try:
            call(
                "update_secret_version_stage",
                SecretId=name_of(key),
                VersionStage=CURRENT_STAGE,
                MoveToVersionId=candidate,
                RemoveFromVersionId=version,
            )
        except RejectedError as exc:
            current = read(key)
            if current and current[1] == candidate:  # an earlier attempt did get through
                return candidate
            raise ConflictError(f"{key} was changed by another process") from exc
        return candidate

    def delete(key: str) -> None:
        call("delete_secret", SecretId=name_of(key), ForceDeleteWithoutRecovery=True)

    def keys(prefix: str) -> list[str]:
        start = f"{name_of(prefix)}/"
        filters = [{"Key": "name", "Values": [start]}]
        names: list[str] = []
        token: dict[str, str] = {}
        while True:
            page = call("list_secrets", Filters=filters, **token)
            names += [entry["Name"] for entry in page["SecretList"]]
            if not page.get("NextToken"):
                break
            token = {"NextToken": page["NextToken"]}
        return sorted(name.removeprefix(f"{base}/") for name in names if name.startswith(start))

    return Store(read, write, delete, keys, check=lambda: read(LEASE_KEY))


@contextmanager
def lease(
    store: Store, now: Callable[[], datetime], seconds: float, key: str = LEASE_KEY
) -> Iterator[None]:
    """Hold the only permission to renew. It expires by itself after a crash."""
    holder = str(uuid4())
    current = store.read(key)
    if current and datetime.fromisoformat(current[0]["expires_at"]) > now():
        raise ConflictError(
            f"another renewal run holds the lease {key} until {current[0]['expires_at']}"
        )
    record = {"holder": holder, "expires_at": (now() + timedelta(seconds=seconds)).isoformat()}
    version = store.write(key, record, current[1] if current else None)
    try:
        yield
    finally:
        released = {"holder": "", "expires_at": datetime.min.replace(tzinfo=UTC).isoformat()}
        try:
            store.write(key, released, version)
        except CertmeshError as exc:  # it expires anyway, and the work is done
            logger.warning("lease not released", extra={"reason": str(exc)})


def content_token(text: str) -> str:
    """A request token that repeats when the content repeats."""
    return str(UUID(bytes=hashlib.sha256(text.encode()).digest()[:16]))


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()

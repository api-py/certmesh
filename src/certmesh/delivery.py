"""Where issued certificates go."""

from __future__ import annotations

import json
import logging
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from certmesh import audit
from certmesh.aws import AwsCall
from certmesh.config import OutputSection, VaultSection
from certmesh.errors import CertmeshError, DeliveryError, NotFoundError, RejectedError
from certmesh.files import make_directory, point_to, write_atomic
from certmesh.models import Bundle
from certmesh.state import content_token
from certmesh.transport import Send
from certmesh.vault import kv_list, kv_read, kv_write

logger = logging.getLogger(__name__)

CURRENT = "current"
FILE_NAMES = {
    "certificate": "certificate.pem",
    "chain": "chain.pem",
    "fullchain": "fullchain.pem",
    "private_key": "private_key.pem",
}


@dataclass(frozen=True, slots=True)
class Destination:
    """A place for certificates. ``check`` runs before anything is ordered.

    ``write`` gets the provider, the name and the bundle and returns the location.
    ``facts`` is what the audit trail should know about the place.
    """

    name: str
    check: Callable[[], object]
    write: Callable[[str, str, Bundle], str]
    facts: Callable[[], Mapping[str, Any]] = dict


def deliver(
    destinations: tuple[Destination, ...],
    policy: Literal["all", "any"],
    provider: str,
    name: str,
    bundle: Bundle,
) -> dict[str, str]:
    """Write to every destination and return the location in each."""
    locations: dict[str, str] = {}
    failures: list[str] = []
    for destination in destinations:
        event: dict[str, Any] = {
            "provider": provider,
            "certificate": name,
            "serial": bundle.serial,
            "not_after": bundle.not_after.isoformat(),
            "destination": destination.name,
        }
        try:
            locations[destination.name] = destination.write(provider, name, bundle)
            location = locations[destination.name]
            audit.record(
                "certificate_delivered", **event, location=location, **destination.facts()
            )
        except CertmeshError as exc:
            audit.record(
                "delivery_failed", failed=True, **event, reason=str(exc), **destination.facts()
            )
            logger.exception(
                "delivery failed", extra={"destination": destination.name, "certificate": name}
            )
            failures.append(f"{destination.name}: {exc}")
    if failures and (policy == "all" or not locations):
        raise DeliveryError("; ".join(failures))
    return locations


def filesystem_destination(base: Path, keep_versions: int) -> Destination:
    """Files below ``base/<name>``.

    Every version has its own directory and ``current`` points to the latest,
    so a reader never sees a certificate next to the key of another one.
    """

    def check() -> None:
        write_atomic(base / ".check", "")
        (base / ".check").unlink(missing_ok=True)

    def write(_provider: str, name: str, bundle: Bundle) -> str:
        home = base / name
        version = f"{bundle.not_before:%Y%m%dT%H%M%S}-{bundle.serial[-16:]}"
        target = home / "versions" / version
        make_directory(target)
        for key, content in contents(bundle).items():
            write_atomic(target / FILE_NAMES[key], content)
        point_to(home / CURRENT, f"versions/{version}")
        for key, content in contents(bundle).items():
            if (home / CURRENT / FILE_NAMES[key]).read_text(encoding="utf-8") != content:
                raise DeliveryError(f"{home}: {key} differs after writing")
        _prune(home / "versions", version, keep_versions)
        return str(home / CURRENT)

    return Destination("filesystem", check, write)


def vault_destination(
    send: Send,
    settings: VaultSection,
    output: OutputSection,
    facts: Callable[[], Mapping[str, Any]] = dict,
) -> Destination:
    """One secret per certificate in a Vault KV engine."""
    own = {name.replace("_", "-"): path for name, path in output.vault_paths.model_dump().items()}
    names: dict[str, str] = output.vault_fields.model_dump()

    def write(provider: str, name: str, bundle: Bundle) -> str:
        path = vault_path(
            own.get(provider) or output.vault_path, provider, name, bundle.not_before
        )
        value = {names[key]: text for key, text in _document(bundle).items() if names[key]}
        kv_write(send, settings, path, value)
        stored = kv_read(send, settings, path)
        if stored is None or stored[0] != value:
            raise DeliveryError(f"vault: {path} differs after writing")
        return f"{settings.kv_mount}/{path}"

    def check() -> None:
        kv_list(send, settings, output.vault_path.partition("{")[0].rpartition("/")[0])

    return Destination("vault", check, write, facts)


def vault_path(template: str, provider: str, name: str, start: datetime) -> str:
    """Fill in a path. The start of the validity never changes, so a repeated write hits it again."""
    return template.format(
        provider=provider,
        name=name,
        year=f"{start:%Y}",
        month=f"{start:%m}",
        date=f"{start:%Y-%m-%d}",
    )


def secrets_manager_destination(call: AwsCall, base: str) -> Destination:
    """One secret per certificate in AWS Secrets Manager."""

    def check() -> None:
        call("list_secrets", MaxResults=1)

    def write(_provider: str, name: str, bundle: Bundle) -> str:
        secret = f"{base}/{name}"
        text = json.dumps(_document(bundle), sort_keys=True)
        value = {"SecretString": text, "ClientRequestToken": content_token(text)}
        try:
            call("put_secret_value", SecretId=secret, **value)
        except NotFoundError:
            try:
                call("create_secret", Name=secret, **value)
            except RejectedError as exc:
                if exc.code != "ResourceExistsException":
                    raise
                call("put_secret_value", SecretId=secret, **value)
        if call("get_secret_value", SecretId=secret)["SecretString"] != text:
            raise DeliveryError(f"secrets manager: {secret} differs after writing")
        return secret

    return Destination("secrets_manager", check, write)


def contents(bundle: Bundle) -> Mapping[str, str]:
    """The documents of a bundle. There is no key when the caller made the request."""
    documents = {
        "certificate": bundle.certificate_pem,
        "chain": bundle.chain_pem,
        "fullchain": bundle.certificate_pem + bundle.chain_pem,
        "private_key": bundle.private_key_pem,
    }
    return {key: text for key, text in documents.items() if text or key != "private_key"}


def _document(bundle: Bundle) -> dict[str, str]:
    return {
        **contents(bundle),
        "common_name": bundle.common_name,
        "serial": bundle.serial,
        "not_after": bundle.not_after.isoformat(),
    }


def _prune(versions: Path, current: str, keep: int) -> None:
    old = sorted(path for path in versions.iterdir() if path.is_dir() and path.name != current)
    for path in old[: max(len(old) - keep, 0)]:
        shutil.rmtree(path, ignore_errors=True)

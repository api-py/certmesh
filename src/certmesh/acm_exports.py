"""Keeps the destinations in step with the certificates that AWS renews by itself.

AWS renews in the background and tells nobody. Every run therefore compares
what ACM holds with what was delivered last, and exports what differs.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import timedelta

from certmesh import audit
from certmesh.app import App
from certmesh.errors import CertmeshError, ConflictError
from certmesh.files import safe_name
from certmesh.issuance import explain
from certmesh.models import Certificate, CertificateQuery
from certmesh.report import Outcome, ReportItem
from certmesh.state import Store

logger = logging.getLogger(__name__)

EXPORTS = "exports"
EVERYTHING = "*"


def is_active(app: App) -> bool:
    """Whether this installation exports from ACM. A client of a certmesh server does not."""
    chosen = bool(app.settings.acm.export) and "acm" in app.providers
    return chosen and not app.settings.remote.url


def selected(app: App) -> tuple[list[Certificate], list[ReportItem]]:
    """The newest exportable certificate per name, and a problem for each wrong selection."""
    wanted = set(app.settings.acm.export)
    listing = app.provider("acm").list_certificates
    assert listing is not None
    newest: dict[str, Certificate] = {}
    seen: set[str] = set()
    for found in listing(CertificateQuery(status="issued")):
        if found.attributes.get("exportable") != "true":
            continue
        matching = wanted & {found.id, found.common_name, EVERYTHING}
        # A wildcard certificate is called *.example.com, so only a lone * means everything.
        if not matching:
            continue
        seen |= matching
        name = safe_name(found.common_name)
        rival = newest.get(name)
        if rival is None or _end(found) > _end(rival):
            newest[name] = found
    problems = [
        ReportItem(_label(entry), "acm", "failed", message="ACM has no exportable certificate")
        for entry in sorted(wanted - seen - {EVERYTHING})
    ]
    return list(newest.values()), problems


def export_changed(
    app: App,
    store: Store,
    chosen: list[Certificate],
    taken: frozenset[str],
    *,
    force: bool,
    dry_run: bool,
    deadline: float,
) -> Iterator[ReportItem]:
    """Export every certificate that differs from its last delivery. Never raises."""
    for certificate in chosen:
        name = safe_name(certificate.common_name)
        try:
            outcome, message = _step(
                app, store, certificate, taken, force=force, dry_run=dry_run, deadline=deadline
            )
        except Exception as exc:  # whatever goes wrong here must not stop the others
            logger.exception("export failed", extra={"certificate": name, "provider": "acm"})
            outcome, message = "failed", explain(exc)
        yield ReportItem(name, "acm", outcome, certificate.not_after, message)


def _step(
    app: App,
    store: Store,
    certificate: Certificate,
    taken: frozenset[str],
    *,
    force: bool,
    dry_run: bool,
    deadline: float,
) -> tuple[Outcome, str]:
    name = safe_name(certificate.common_name)
    if name in taken:
        raise ConflictError(f"another provider already delivers {name}")
    key = f"{EXPORTS}/{name}"
    current = store.read(key)
    # From before the export. Should AWS renew in between, the next run exports again.
    state = {
        "certificate_id": certificate.id,
        "not_before": str(certificate.not_before),
        "not_after": str(certificate.not_after),
    }
    if current and current[0] == state and not force:
        return _still_valid(app, certificate)
    if dry_run:
        return "due", "not exported yet"
    if app.runtime.monotonic() >= deadline:
        return "failed", "out of time"
    bundle = app.acm().export(certificate.id)
    app.deliver("acm", name, bundle)
    try:
        store.write(key, state, current[1] if current else None)
    except CertmeshError as exc:  # delivered, and doing it again is harmless
        logger.warning("export not recorded", extra={"certificate": name, "reason": str(exc)})
    audit.record(
        "certificate_exported",
        provider="acm",
        certificate=name,
        certificate_id=certificate.id,
        serial=bundle.serial,
        not_after=bundle.not_after.isoformat(),
    )
    return "exported", ""


def _still_valid(app: App, certificate: Certificate) -> tuple[Outcome, str]:
    if certificate.not_after is None:
        return "valid", ""
    remaining = certificate.not_after - app.runtime.now()
    if remaining > timedelta(days=app.settings.acm.export_alarm_days):
        return "valid", ""
    return "failed", f"{max(remaining.days, 0)} days left, AWS has not renewed it"


def _end(certificate: Certificate) -> float:
    return certificate.not_after.timestamp() if certificate.not_after else 0.0


def _label(entry: str) -> str:
    return entry if entry.startswith("arn:") else safe_name(entry)

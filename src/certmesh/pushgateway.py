"""Report a renewal run to a Prometheus Pushgateway."""

from __future__ import annotations

from urllib.parse import quote

import requests

from certmesh.config import Settings
from certmesh.renewal import Outcome, Report
from certmesh.resilience import Upstream
from certmesh.transport import make_send

OUTCOMES: tuple[Outcome, ...] = ("renewed", "due", "valid", "pending", "deferred", "failed")


def render(report: Report) -> str:
    """The run in the Prometheus text format."""
    lines = [
        "# TYPE certmesh_renewal_certificates gauge",
        *(
            f'certmesh_renewal_certificates{{outcome="{name}"}} {report.count(name)}'
            for name in OUTCOMES
        ),
        "# TYPE certmesh_renewal_last_run_timestamp_seconds gauge",
        f"certmesh_renewal_last_run_timestamp_seconds {report.finished_at.timestamp()}",
        "# TYPE certmesh_renewal_success gauge",
        f"certmesh_renewal_success {int(report.successful)}",
    ]
    dated = [item for item in report.items if item.not_after]
    if dated:
        lines.append("# TYPE certmesh_certificate_not_after_timestamp_seconds gauge")
    lines += [
        "certmesh_certificate_not_after_timestamp_seconds"
        f'{{certificate="{_label(item.name)}",provider="{item.provider}"}} {item.not_after.timestamp()}'
        for item in dated
        if item.not_after
    ]
    return "\n".join(lines) + "\n"


def _label(value: str) -> str:
    return value.replace("\\", r"\\").replace('"', r"\"").replace("\n", r"\n")


def push(settings: Settings, report: Report, upstream: Upstream) -> None:
    """Replace the metrics of this installation, or of its run for certain providers."""
    section = settings.renewal
    send = make_send(requests.Session(), upstream, section.pushgateway_url, settings.http)
    group = f"/metrics/job/certmesh/instance/{quote(section.pushgateway_instance, safe='')}"
    if report.providers:
        group += f"/run/{'+'.join(report.providers)}"
    send(
        "PUT",
        group,
        data=render(report),
        headers={"Content-Type": "text/plain; version=0.0.4"},
        idempotent=True,
    )

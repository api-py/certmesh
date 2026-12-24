"""Model Context Protocol server, so that AI assistants can work with certificates.

It speaks over standard input and output and runs with the rights of the user
who starts it. Tools that change anything exist only when ``mcp.allow_changes``
is true. No tool ever returns a private key.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict
from datetime import timedelta
from functools import wraps
from itertools import islice
from typing import Annotated, Any

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from certmesh import __version__, audit, history
from certmesh.app import App
from certmesh.config import ProviderName
from certmesh.errors import CertmeshError, InputError
from certmesh.files import safe_name
from certmesh.issuance import explain, open_requests
from certmesh.models import CertificateQuery, IssueRequest, RevocationReason
from certmesh.renewal import inventory, issue, renew

INSTRUCTIONS = (
    "certmesh manages TLS certificates at several authorities. Look things up before you "
    "change them. Issuing can cost money and revoking cannot be undone, so confirm both "
    "with the person you work for. Private keys are never shown."
)
LOOKS = ToolAnnotations(read_only_hint=True, open_world_hint=True)
CHANGES = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)
DESTROYS = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True)

Limit = Annotated[int, Field(ge=1, le=500, description="Most entries to return")]


def create_mcp_server(app: App) -> MCPServer[Any]:
    """Build the server for an application."""
    server: MCPServer[Any] = MCPServer(
        "certmesh", version=__version__, instructions=INSTRUCTIONS, log_level=None
    )

    @server.tool(annotations=LOOKS)
    @_reported
    def list_providers() -> list[str]:
        """Names of the certificate providers this installation may use."""
        return list(app.providers)

    @server.tool(annotations=LOOKS)
    @_reported
    def list_certificates(
        provider: ProviderName,
        common_name: Annotated[str, Field(description="Part of the common name")] = "",
        expiring_within_days: Annotated[int | None, Field(ge=0)] = None,
        limit: Limit = 50,
    ) -> list[dict[str, Any]]:
        """Certificates at one provider, optionally only those that expire soon."""
        operation = app.provider(provider).list_certificates
        if operation is None:
            raise InputError(f"{provider} cannot list certificates")
        now = app.runtime.now()
        found = operation(CertificateQuery(common_name=common_name))
        if expiring_within_days is not None:
            until = now + timedelta(days=expiring_within_days)
            found = (item for item in found if item.not_after and now <= item.not_after <= until)
        return [asdict(item) for item in islice(found, limit)]

    @server.tool(annotations=LOOKS)
    @_reported
    def describe_certificate(provider: ProviderName, certificate_id: str) -> dict[str, Any]:
        """Everything a provider knows about one certificate."""
        operation = app.provider(provider).describe
        if operation is None:
            raise InputError(f"{provider} cannot describe certificates")
        return asdict(operation(certificate_id))

    @server.tool(annotations=LOOKS)
    @_reported
    def managed_certificates() -> list[dict[str, Any]]:
        """Certificates this installation issued and keeps renewing."""
        return [asdict(item) for item in inventory(app.store())]

    @server.tool(annotations=LOOKS)
    @_reported
    def renewal_plan() -> list[dict[str, Any]]:
        """What the next renewal run would do. Nothing is changed."""
        return [asdict(item) for item in renew(app, dry_run=True).items]

    @server.tool(annotations=LOOKS)
    @_reported
    def renewal_history(
        name: Annotated[str, Field(description="Only what happened to this certificate")] = "",
        limit: Annotated[int, Field(ge=1, le=100)] = 10,
    ) -> list[dict[str, Any]]:
        """Past renewal runs with their problems, the latest first."""
        wanted = safe_name(name) if name else ""
        found = history.runs(app.store(), app.runtime.now(), certificate=wanted)
        return [asdict(run) for run in found[:limit]]

    @server.tool(annotations=LOOKS)
    @_reported
    def open_certificate_requests() -> list[dict[str, str]]:
        """Requests that were sent and are not finished."""
        shown = ("name", "provider", "common_name", "stage", "reference", "created_at", "message")
        return [
            {field: getattr(item, field) for field in shown} for item in open_requests(app.store())
        ]

    if app.settings.mcp.allow_changes:
        _add_changes(server, app)
    return server


def _add_changes(server: MCPServer[Any], app: App) -> None:
    @server.tool(annotations=CHANGES)
    @_reported
    def issue_certificate(
        provider: ProviderName, common_name: str, alternative_names: list[str] | None = None
    ) -> dict[str, Any]:
        """Issue a certificate and store it with its key at the configured destinations."""
        issued = issue(app, provider, IssueRequest(common_name, tuple(alternative_names or ())))
        return {
            "name": issued.name,
            "certificate_id": issued.certificate_id,
            "serial": issued.bundle.serial,
            "not_after": issued.bundle.not_after,
            "locations": issued.locations,
        }

    @server.tool(annotations=CHANGES)
    @_reported
    def renew_due_certificates(
        providers: list[ProviderName] | None = None,
    ) -> list[dict[str, Any]]:
        """Renew every managed certificate that is due, optionally of some providers only."""
        return [asdict(item) for item in renew(app, providers=providers or ()).items]

    @server.tool(annotations=DESTROYS)
    @_reported
    def revoke_certificate(
        provider: ProviderName,
        certificate_id: str,
        reason: RevocationReason = "unspecified",
        comment: str = "",
    ) -> str:
        """Revoke a certificate for good."""
        operation = app.provider(provider).revoke
        if operation is None:
            raise InputError(f"{provider} cannot revoke certificates")
        operation(certificate_id, reason, comment)
        audit.record(
            "certificate_revoked", provider=provider, certificate_id=certificate_id, reason=reason
        )
        return f"{certificate_id} is revoked"


def _reported[**P, T](tool: Callable[P, T]) -> Callable[P, T]:
    """Turn certmesh errors into messages the assistant can act on."""

    @wraps(tool)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            with audit.acting(audit.local_user("mcp")):
                return tool(*args, **kwargs)
        except CertmeshError as exc:
            raise ToolError(explain(exc)) from exc

    return wrapped

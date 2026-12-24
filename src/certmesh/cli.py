"""Command line interface."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import sys
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict
from datetime import datetime, timedelta
from enum import IntEnum
from itertools import islice
from pathlib import Path
from types import FrameType
from typing import Any, NoReturn, get_args

import click
import yaml
from click.shell_completion import get_completion_class

from certmesh import __version__, audit, history
from certmesh.app import App, open_app
from certmesh.config import ProviderName, RemoteSection, default_text, load_settings
from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    ConflictError,
    InputError,
    NotFoundError,
    OutcomeUnknownError,
    PartialFailureError,
    TransientError,
)
from certmesh.files import safe_name
from certmesh.issuance import Issued, discard, load, open_requests, pending_key
from certmesh.logs import configure_logging, redact_fields
from certmesh.models import CertificateQuery, IssueRequest, RevocationReason
from certmesh.portforward import forwarded
from certmesh.pushgateway import push
from certmesh.renewal import finish, forget, inventory, issue, renew
from certmesh.report import Report
from certmesh.resilience import make_upstream

logger = logging.getLogger(__name__)

PROVIDERS = click.Choice(get_args(ProviderName))
REASONS = click.Choice(get_args(RevocationReason))
PROGRAM = "certmesh"


class Exit(IntEnum):
    """Exit codes. They are part of the interface."""

    SUCCESS = 0
    FAILED = 1
    USAGE = 2
    CONFIGURATION = 3
    AUTHENTICATION = 4
    NOT_FOUND = 5
    TRY_LATER = 6
    PARTIAL = 7
    WORK_FOUND = 8
    INTERNAL = 70
    INTERRUPTED = 130
    TERMINATED = 143


# The first matching type wins.
CODES: tuple[tuple[type[CertmeshError], Exit], ...] = (
    (InputError, Exit.USAGE),
    (ConfigurationError, Exit.CONFIGURATION),
    (AuthenticationError, Exit.AUTHENTICATION),
    (NotFoundError, Exit.NOT_FOUND),
    (TransientError, Exit.TRY_LATER),
    (OutcomeUnknownError, Exit.TRY_LATER),
    (ConflictError, Exit.TRY_LATER),
    (PartialFailureError, Exit.PARTIAL),
)


def exit_code(error: CertmeshError) -> Exit:
    """The exit code of an error."""
    return next((code for kind, code in CODES if isinstance(error, kind)), Exit.FAILED)


def main(arguments: Sequence[str] | None = None) -> NoReturn:
    """Entry point. Every way out has a defined exit code."""
    signal.signal(signal.SIGTERM, _terminate)
    try:
        result = cli.main(args=arguments, prog_name=PROGRAM, standalone_mode=False)
        code = result if isinstance(result, int) else Exit.SUCCESS
    except click.ClickException as exc:
        exc.show()
        code = exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else Exit.FAILED
    except (click.Abort, KeyboardInterrupt):
        click.echo("Interrupted.", err=True)
        code = Exit.INTERRUPTED
    except CertmeshError as exc:
        click.echo(f"Error: {exc}", err=True)
        code = exit_code(exc)
    except Exception as exc:
        logger.debug("unexpected error", exc_info=True)
        click.echo(
            f"Internal error: {type(exc).__name__}. Set CM_LOGGING_LEVEL=DEBUG for details.",
            err=True,
        )
        code = Exit.INTERNAL
    _leave(code)


def _leave(code: int) -> NoReturn:
    """Exit, after a stop signal also when a thread still waits for a slow authority.

    Python would wait for that thread until the container is killed. The request
    is recorded, so nothing is lost.
    """
    main_thread = threading.main_thread()
    busy = any(not item.daemon for item in threading.enumerate() if item is not main_thread)
    if code == Exit.TERMINATED and busy:
        _leave_now(code)
    sys.exit(code)


def _leave_now(code: int) -> NoReturn:
    logging.shutdown()
    os._exit(code)


def _terminate(_signal: int, _frame: FrameType | None) -> NoReturn:
    """Unwind normally, so that the lease is released and children are stopped."""
    sys.exit(Exit.TERMINATED)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option(
    "--config",
    "config_file",
    type=click.Path(dir_okay=False, path_type=Path),
    help="YAML file with settings. CM_CONFIG_FILE does the same.",
)
@click.option("--remote", help="Address of a certmesh API to use instead of the providers.")
@click.option("--json", "as_json", is_flag=True, help="Print JSON instead of tables.")
@click.version_option(__version__, prog_name=PROGRAM)
@click.pass_context
def cli(ctx: click.Context, config_file: Path | None, remote: str | None, as_json: bool) -> None:
    """Issue, deliver, renew and revoke TLS certificates."""
    opened: list[App] = []

    def get_app() -> App:
        if not opened:
            settings = load_settings(config_file)
            configure_logging(settings.logging)
            address = remote or settings.remote.url
            if address.startswith("k8s://"):
                address = ctx.with_resource(forwarded(address, settings.http.read_timeout_seconds))
            section = settings.remote.model_dump() | {"url": address}
            opened.append(
                open_app(settings.model_copy(update={"remote": RemoteSection(**section)}))
            )
        return opened[0]

    audit.become(audit.local_user("cli"))
    ctx.obj = {"app": get_app, "json": as_json, "config_file": config_file}


def _app(ctx: click.Context) -> App:
    app: App = ctx.obj["app"]()
    return app


# ---------------------------------------------------------------- certificates


@cli.command("list")
@click.argument("provider", type=PROVIDERS)
@click.option("--cn", "common_name", default="", help="Part of the common name.")
@click.option("--status", default="", help="Status as the provider names it.")
@click.option("--expiring-within", type=click.IntRange(min=0), metavar="DAYS")
@click.option("--limit", type=click.IntRange(min=1))
@click.pass_context
def list_command(
    ctx: click.Context,
    provider: str,
    common_name: str,
    status: str,
    expiring_within: int | None,
    limit: int | None,
) -> None:
    """List the certificates at a provider."""
    app = _app(ctx)
    operation = _supported(app.provider(provider).list_certificates, provider, "list")
    found = operation(CertificateQuery(common_name, status))
    if expiring_within is not None:
        now = app.runtime.now()
        until = now + timedelta(days=expiring_within)
        found = (item for item in found if item.not_after and now <= item.not_after <= until)
    _show(ctx, islice(found, limit), ("id", "common_name", "status", "not_after"))


@cli.command()
@click.argument("provider", type=PROVIDERS)
@click.argument("certificate_id")
@click.pass_context
def show(ctx: click.Context, provider: str, certificate_id: str) -> None:
    """Show everything a provider knows about a certificate."""
    operation = _supported(_app(ctx).provider(provider).describe, provider, "describe")
    _print(operation(certificate_id))


@cli.command()
@click.argument("provider", type=PROVIDERS)
@click.argument("certificate_id")
@click.pass_context
def download(ctx: click.Context, provider: str, certificate_id: str) -> None:
    """Print a certificate and its chain as PEM."""
    operation = _supported(_app(ctx).provider(provider).download, provider, "download")
    click.echo(operation(certificate_id).strip())


@cli.command("issue")
@click.argument("provider", type=PROVIDERS)
@click.option("--cn", "common_name", default="", help="Common name.")
@click.option("--san", "sans", multiple=True, help="Alternative name. Repeat for more.")
@click.option("--name", default="", help="Name at the destinations. Default: the common name.")
@click.option(
    "--csr",
    "csr_file",
    type=click.File("r", encoding="utf-8"),
    help="Signing request to use. certmesh then never holds the key.",
)
@click.pass_context
def issue_command(
    ctx: click.Context,
    provider: str,
    common_name: str,
    sans: tuple[str, ...],
    name: str,
    csr_file: Any,
) -> None:
    """Issue a certificate and deliver it to the configured destinations."""
    if bool(common_name) == bool(csr_file):
        raise click.UsageError("Give either --cn or --csr.")
    csr_pem = csr_file.read() if csr_file else ""
    wanted = IssueRequest(common_name, sans, name)
    _print_issued(issue(_app(ctx), provider, wanted, csr_pem=csr_pem))


@cli.command()
@click.argument("provider", type=PROVIDERS)
@click.argument("certificate_id")
@click.option("--reason", type=REASONS, default="unspecified", show_default=True)
@click.option("--comment", default="")
@click.confirmation_option(prompt="Revoking cannot be undone. Continue?")
@click.pass_context
def revoke(
    ctx: click.Context,
    provider: str,
    certificate_id: str,
    reason: RevocationReason,
    comment: str,
) -> None:
    """Revoke a certificate."""
    operation = _supported(_app(ctx).provider(provider).revoke, provider, "revoke")
    operation(certificate_id, reason, comment)
    audit.record(
        "certificate_revoked", provider=provider, certificate_id=certificate_id, reason=reason
    )
    click.echo(f"{certificate_id} is revoked.")


# ------------------------------------------------------------- renewal and state


@cli.command("renew")
@click.option("--name", "names", multiple=True, help="Only this certificate. Repeat for more.")
@click.option(
    "--provider",
    "providers",
    multiple=True,
    type=PROVIDERS,
    help="Only this provider. Repeat for more. Runs for different providers may overlap.",
)
@click.option("--force", is_flag=True, help="Renew even if it is not due.")
@click.option("--dry-run", is_flag=True, help="Only report. Exit code 8 means there is work.")
@click.pass_context
def renew_command(
    ctx: click.Context,
    names: tuple[str, ...],
    providers: tuple[str, ...],
    force: bool,
    dry_run: bool,
) -> int:
    """Finish open requests and renew every certificate that is due."""
    if force and not names:
        raise click.UsageError("--force needs at least one --name.")
    app = _app(ctx)
    report = renew(app, dry_run=dry_run, only=names, providers=providers, force=force)
    _show(ctx, report.items, ("name", "provider", "outcome", "not_after", "message"))
    if app.settings.renewal.pushgateway_url and not dry_run:
        _push(app, report)
    if not report.successful:
        return Exit.PARTIAL
    if dry_run:
        found = report.count("due") + report.count("pending")
        return Exit.WORK_FOUND if found else Exit.SUCCESS
    return Exit.SUCCESS


@cli.command("history")
@click.option("--name", default="", help="Only what happened to this certificate.")
@click.option("--provider", type=PROVIDERS, help="Only this provider.")
@click.option("--limit", type=click.IntRange(1, 100), default=10, show_default=True)
@click.pass_context
def history_command(ctx: click.Context, name: str, provider: str | None, limit: int) -> None:
    """Show past renewal runs, whoever started them."""
    app = _app(ctx)
    wanted = safe_name(name) if name else ""
    found = history.runs(
        app.store(), app.runtime.now(), provider=provider or "", certificate=wanted
    )[:limit]
    if wanted or provider:
        events = [{"started_at": run.started_at, **item} for run in found for item in run.items]
        _show(ctx, events, ("started_at", "name", "provider", "outcome", "not_after", "message"))
        return
    if ctx.obj["json"]:
        _show(ctx, found, ())
        return
    rows = [
        {
            **asdict(run),
            "result": ", ".join(f"{total} {outcome}" for outcome, total in run.counts.items()),
        }
        for run in found
    ]
    _show(ctx, rows, ("started_at", "id", "state", "source", "user_name", "result", "message"))


@cli.command()
@click.argument("names", nargs=-1)
@click.pass_context
def resume(ctx: click.Context, names: tuple[str, ...]) -> None:
    """Continue open requests, for example after a crash or a timeout."""
    app = _app(ctx)
    requests = [item for item in open_requests(app.store()) if not names or item.name in names]
    if not requests:
        click.echo("There are no open requests.")
        return
    failures = []
    for request in requests:
        try:
            _print_issued(finish(app, request))
        except CertmeshError as exc:
            click.echo(f"{request.name}: {exc}", err=True)
            failures.append(exc)
    if len(failures) == len(requests) == 1:
        raise failures[0]
    if failures:
        raise PartialFailureError(f"{len(failures)} of {len(requests)} requests are not finished")


@cli.command()
@click.pass_context
def pending(ctx: click.Context) -> None:
    """List open requests."""
    columns = ("name", "provider", "stage", "reference", "created_at", "message")
    rows = [
        {column: getattr(item, column) for column in columns}
        for item in open_requests(_app(ctx).store())
    ]
    _show(ctx, rows, columns)


@cli.command()
@click.argument("provider", type=PROVIDERS)
@click.argument("name")
@click.confirmation_option(prompt="This deletes the private key of the request. Continue?")
@click.pass_context
def abandon(ctx: click.Context, provider: str, name: str) -> None:
    """Drop an open request and its private key."""
    store = _app(ctx).store()
    request = load(store, pending_key(provider, name))
    if request is None:
        raise NotFoundError(f"{provider} has no open request named {name}")
    discard(store, request)
    audit.record("request_abandoned", provider=provider, certificate=name, request=request.key)
    click.echo(f"The request for {name} is gone.")


@cli.command()
@click.pass_context
def managed(ctx: click.Context) -> None:
    """List the certificates certmesh keeps renewing."""
    _show(
        ctx,
        inventory(_app(ctx).store()),
        ("name", "provider", "common_name", "not_after", "failure"),
    )


@cli.command("forget")
@click.argument("name")
@click.pass_context
def forget_command(ctx: click.Context, name: str) -> None:
    """Stop renewing a certificate."""
    forget(_app(ctx).store(), name)
    audit.record("certificate_forgotten", certificate=name)
    click.echo(f"{name} is no longer renewed.")


# ------------------------------------------------------------------------- acm


@cli.group()
def acm() -> None:
    """Certificates whose keys AWS Certificate Manager creates."""


@acm.command("request")
@click.option("--cn", "common_name", required=True)
@click.option("--san", "sans", multiple=True)
@click.option("--exportable", is_flag=True, help="Allow the export of the key. AWS charges.")
@click.pass_context
def acm_request(
    ctx: click.Context, common_name: str, sans: tuple[str, ...], exportable: bool
) -> None:
    """Request a public certificate."""
    click.echo(_app(ctx).acm().request(IssueRequest(common_name, sans), exportable))


@acm.command("records")
@click.argument("certificate_id")
@click.option("--publish", is_flag=True, help="Write them to the configured Route 53 zone.")
@click.pass_context
def acm_records(ctx: click.Context, certificate_id: str, publish: bool) -> None:
    """Show the DNS records that prove control over the names."""
    operations = _app(ctx).acm()
    _show(ctx, operations.records(certificate_id), ("name", "type", "value"))
    if publish:
        click.echo(f"{operations.publish(certificate_id)} records published.", err=True)


@acm.command("export")
@click.argument("certificate_id")
@click.option("--name", default="", help="Name at the destinations. Default: the common name.")
@click.pass_context
def acm_export(ctx: click.Context, certificate_id: str, name: str) -> None:
    """Export certificate and key to the configured destinations."""
    app = _app(ctx)
    bundle = app.acm().export(certificate_id)
    target = safe_name(name or bundle.common_name)
    locations = app.deliver("acm", target, bundle)
    _print_issued(Issued(target, "acm", certificate_id, certificate_id, bundle, locations))


@acm.command("renew")
@click.argument("certificate_id")
@click.pass_context
def acm_renew(ctx: click.Context, certificate_id: str) -> None:
    """Ask AWS to renew an exported private certificate now."""
    _app(ctx).acm().renew(certificate_id)
    click.echo("AWS renews the certificate in the background. Export it again afterwards.")


@acm.command("delete")
@click.argument("certificate_id")
@click.confirmation_option(prompt="Delete the certificate from ACM?")
@click.pass_context
def acm_delete(ctx: click.Context, certificate_id: str) -> None:
    """Delete a certificate from ACM."""
    _app(ctx).acm().delete(certificate_id)
    audit.record("certificate_deleted", provider="acm", certificate_id=certificate_id)
    click.echo(f"{certificate_id} is deleted.")


# --------------------------------------------------------------- configuration


@cli.group("config")
def config_group() -> None:
    """Look at the configuration."""


@config_group.command("show")
@click.pass_context
def config_show(ctx: click.Context) -> None:
    """Print the effective settings without secrets."""
    settings = load_settings(ctx.obj["config_file"])
    click.echo(yaml.safe_dump(redact_fields(settings.model_dump(mode="json")), sort_keys=False))


@config_group.command("defaults")
def config_defaults() -> None:
    """Print every setting with its default. A good start for your own file."""
    click.echo(default_text())


@config_group.command("check")
@click.pass_context
def config_check(ctx: click.Context) -> None:
    """Check settings, credentials, state store and destinations."""
    app = _app(ctx)
    checks: list[tuple[str, Callable[[], Any]]] = [
        ("settings", lambda: None),
        *(
            (f"provider {name}", lambda name=name: _check_provider(app, name))
            for name in app.providers
        ),
        ("state store", lambda: app.store().check()),
        *((f"destination {item.name}", item.check) for item in app.destinations()),
    ]
    if not app.providers:
        click.echo("note    no provider is enabled")
    failures = []
    for name, check in checks:
        try:
            check()
            click.echo(f"ok      {name}")
        except CertmeshError as exc:
            click.echo(f"failed  {name}: {exc}")
            failures.append(exc)
    if failures:
        raise failures[0]


# --------------------------------------------------------------------- servers


@cli.command()
@click.pass_context
def serve(ctx: click.Context) -> None:
    """Run the REST API and a metrics endpoint."""
    try:
        import uvicorn
        from prometheus_client import CollectorRegistry, start_http_server

        from certmesh.api.server import create_api
    except ImportError as exc:
        raise ConfigurationError('serve needs: pip install "certmesh[api]"') from exc
    app = _app(ctx)
    settings = app.settings.api
    registry = CollectorRegistry()
    api = create_api(app, registry)
    try:
        start_http_server(settings.metrics_port, settings.host, registry=registry)
    except OSError as exc:
        address = f"{settings.host}:{settings.metrics_port}"
        raise ConfigurationError(f"cannot serve metrics on {address}: {exc.strerror}") from exc
    config = uvicorn.Config(
        api,
        host=settings.host,
        port=settings.port,
        log_config=None,
        access_log=False,
        server_header=False,
        timeout_graceful_shutdown=settings.shutdown_seconds,
    )
    # Not uvicorn.run, because that waits without limit for threads that are still busy.
    loop = (config.get_loop_factory() or asyncio.new_event_loop)()
    loop.run_until_complete(uvicorn.Server(config).serve())


@cli.command("mcp")
@click.pass_context
def mcp_command(ctx: click.Context) -> None:
    """Run a Model Context Protocol server on standard input and output."""
    try:
        from certmesh.mcp_server import create_mcp_server
    except ImportError as exc:
        raise ConfigurationError('mcp needs: pip install "certmesh[mcp]"') from exc
    server = create_mcp_server(_app(ctx))
    # Reading standard input cannot be interrupted. Requests are recorded, so leaving is safe.
    signal.signal(signal.SIGTERM, lambda *_: _leave_now(Exit.TERMINATED))
    server.run("stdio")


@cli.command()
@click.argument("shell", type=click.Choice(["bash", "zsh", "fish"]))
def completion(shell: str) -> None:
    """Print a shell completion script."""
    maker = get_completion_class(shell)
    assert maker is not None
    click.echo(maker(cli, {}, PROGRAM, "_CERTMESH_COMPLETE").source())


# --------------------------------------------------------------------- helpers


def _check_provider(app: App, name: str) -> None:
    check = app.provider(name).check
    if check:
        check()


def _supported[T](operation: T | None, provider: str, action: str) -> T:
    if operation is None:
        raise InputError(f"{provider} does not support {action}")
    return operation


def _push(app: App, report: Report) -> None:
    upstream = make_upstream("pushgateway", app.settings.resilience, app.runtime)
    try:
        push(app.settings, report, upstream)
    except CertmeshError as exc:  # the certificates matter more than their metrics
        logger.warning("metrics not pushed", extra={"reason": str(exc)})


def _print_issued(issued: Issued) -> None:
    _print(
        {
            "name": issued.name,
            "provider": issued.provider,
            "certificate_id": issued.certificate_id,
            "serial": issued.bundle.serial,
            "not_after": issued.bundle.not_after,
            "locations": issued.locations,
        }
    )


def _plain(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else asdict(value)


def _default(value: object) -> str:
    return value.isoformat() if isinstance(value, datetime) else str(value)


def _print(value: Any) -> None:
    click.echo(json.dumps(_plain(value), indent=2, default=_default))


def _show(ctx: click.Context, items: Iterable[Any], columns: Sequence[str]) -> None:
    rows = [_plain(item) for item in items]
    if ctx.obj["json"]:
        click.echo(json.dumps(rows, indent=2, default=_default))
        return
    if not rows:
        click.echo("Nothing found.", err=True)
        return
    header = [column.replace("_", " ").upper() for column in columns]
    table = [header, *([_cell(row.get(column)) for column in columns] for row in rows)]
    widths = [max(map(len, column)) for column in zip(*table, strict=True)]
    for line in table:
        click.echo(
            "  ".join(cell.ljust(width) for cell, width in zip(line, widths, strict=True)).rstrip()
        )


def _cell(value: object) -> str:
    if isinstance(value, datetime):
        return f"{value:%Y-%m-%d %H:%M}"
    return "" if value is None else str(value)

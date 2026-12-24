"""The REST API: a signing request goes in, a certificate comes out.

The server never sees a private key. Requests to slow authorities are answered
at once and worked on in the background, so a client polls instead of holding
a connection open.
"""

import ipaddress
import logging
import math
import re
import threading
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import AbstractContextManager, asynccontextmanager, contextmanager
from dataclasses import dataclass
from datetime import datetime
from itertools import islice
from typing import Annotated, Any, Literal, Self

import requests
from anyio import CapacityLimiter, to_thread
from fastapi import BackgroundTasks, Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CollectorRegistry, Counter
from prometheus_client.core import GaugeMetricFamily
from pydantic import BaseModel, ConfigDict, Field, model_validator

from certmesh import __version__, audit, history
from certmesh.api.auth import Validate, make_validator
from certmesh.api.middleware import limit_body, observe, request_id
from certmesh.api.renewals import make_runner, run_identifier
from certmesh.app import App
from certmesh.config import ApiSection, ProviderName
from certmesh.crypto import csr_fingerprint
from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    ConflictError,
    InputError,
    NotFoundError,
    NotSentError,
    OutcomeUnknownError,
    RejectedError,
    TransientError,
    ValidationError,
)
from certmesh.files import safe_name
from certmesh.issuance import REQUESTS, Desk, advance, discard, explain, load, prepare, save
from certmesh.issuance import Request as Recorded
from certmesh.models import Certificate, CertificateQuery, IssueRequest, Provider, RevocationReason
from certmesh.renewal import Selection, due_from, inventory
from certmesh.resilience import make_upstream, time_limit
from certmesh.transport import make_send

logger = logging.getLogger(__name__)

BREAKER_VALUES = {"closed": 0, "half_open": 1, "open": 2}
MAX_LISTED = 5000


PRINTABLE = r"^[^\x00-\x1f\x7f]+$"
RUN_ID = re.compile(r"[0-9a-f]{32}")
Name = Annotated[str, Field(min_length=1, max_length=253, pattern=PRINTABLE)]


class NewRequest(BaseModel):
    """A signing request for one provider."""

    model_config = ConfigDict(extra="forbid")

    provider: ProviderName
    csr: Annotated[str, Field(max_length=16_384)]
    name: Annotated[str, Field(max_length=200)] = ""
    renewal_of: Annotated[str, Field(max_length=2048)] = ""


class RequestView(BaseModel):
    """Where a request stands. ``certificate_pem`` appears once it is issued."""

    id: str
    provider: str
    common_name: str
    stage: Literal["pending", "submitted", "issued", "rejected"]
    reference: str
    certificate_id: str
    certificate_pem: str
    message: str


class Revocation(BaseModel):
    """A certificate to revoke."""

    model_config = ConfigDict(extra="forbid")

    provider: ProviderName
    certificate_id: Annotated[str, Field(max_length=2048, pattern=PRINTABLE)]
    reason: RevocationReason = "unspecified"
    comment: Annotated[str, Field(max_length=250)] = ""


class CertificateList(BaseModel):
    """Certificates of one provider. ``truncated`` tells that there are more."""

    items: list[Certificate]
    truncated: bool


class NewRenewal(BaseModel):
    """Which certificates to renew. Nothing given means everything that is due."""

    model_config = ConfigDict(extra="forbid")

    providers: Annotated[list[ProviderName], Field(max_length=10)] = []
    names: Annotated[list[Name], Field(max_length=100)] = []
    force: bool = False
    dry_run: bool = False

    @model_validator(mode="after")
    def _forced_by_name(self) -> Self:
        if self.force and not self.names:
            raise ValueError("force needs at least one name")
        return self


class RenewalView(BaseModel):
    """A renewal run. ``items`` leaves out certificates that were simply valid."""

    id: str
    state: history.State
    source: str
    user_name: str
    started_at: str
    finished_at: str
    providers: list[str]
    names: list[str]
    force: bool
    dry_run: bool
    counts: dict[str, int]
    items: list[dict[str, str]]
    items_left_out: int
    message: str


class RenewalList(BaseModel):
    """Recorded runs, the latest first."""

    items: list[RenewalView]


class ManagedView(BaseModel):
    """A certificate that certmesh keeps renewing, and when it is due."""

    name: str
    provider: str
    common_name: str
    not_after: datetime
    renew_from: datetime
    failure: str


class ManagedList(BaseModel):
    """Every certificate that certmesh keeps renewing, the next one first."""

    items: list[ManagedView]


def create_api(app: App, registry: CollectorRegistry | None = None) -> FastAPI:
    """Build the API for an application."""
    settings = app.settings.api
    metrics = registry or CollectorRegistry()
    runner = make_runner(app)

    @asynccontextmanager
    async def lifespan(_api: FastAPI) -> AsyncIterator[None]:
        yield
        await to_thread.run_sync(runner.stop)

    api = FastAPI(
        lifespan=lifespan,
        title="certmesh",
        version=__version__,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )
    validate = _validator(app)
    bearer = HTTPBearer(auto_error=False)

    def allow(scope: str) -> Any:
        def check(
            request: Request,
            credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
        ) -> None:
            if validate is None:
                request.state.actor = audit.local_user("api")
                return
            if credentials is None:
                raise AuthenticationError("a bearer token is required")
            caller = validate(credentials.credentials)
            request.state.actor = audit.Actor("api", caller.user, caller.user_name)
            if scope not in caller.scopes:
                raise MissingScopeError(scope)

        return Depends(check)

    may_read = [allow(settings.auth.read_scope)]
    may_write = [allow(settings.auth.write_scope)]
    may_revoke = [allow(settings.auth.admin_scope)]
    work = _worker(app, metrics)
    ready = _readiness(app)
    own_thread = CapacityLimiter(1)
    direct = _gate(settings.direct_requests)

    @api.get("/healthz")
    async def healthz() -> dict[str, str]:
        """The process is alive. Needs no worker thread, so it answers under any load."""
        return {"status": "ok", "version": __version__}

    @api.get("/readyz")
    async def readyz() -> JSONResponse:
        """The record store is reachable. Checked at most once per interval.

        The check has a thread of its own, so slow authorities cannot delay it.
        """
        problem = await to_thread.run_sync(ready, limiter=own_thread, abandon_on_cancel=True)
        return JSONResponse(
            {"status": "unavailable" if problem else "ok"}, status_code=503 if problem else 200
        )

    @api.get("/v1/providers", dependencies=may_read)
    def providers() -> dict[str, dict[str, bool]]:
        """Enabled providers and what each of them supports."""
        return {name: capabilities(app, name) for name in app.providers}

    @api.get("/v1/providers/{provider}/certificates", dependencies=may_read)
    def list_certificates(
        provider: ProviderName,
        common_name: Annotated[str, Query(max_length=253)] = "",
        status: Annotated[str, Query(max_length=50)] = "",
        limit: Annotated[int, Query(ge=1, le=MAX_LISTED)] = MAX_LISTED,
    ) -> CertificateList:
        """Certificates of one provider."""
        operation = supported(provider_of(app, provider).list_certificates, provider, "listing")
        with direct():
            found = list(islice(operation(CertificateQuery(common_name, status)), limit + 1))
        return CertificateList(items=found[:limit], truncated=len(found) > limit)

    @api.get(
        "/v1/providers/{provider}/certificates/{certificate_id:path}",
        dependencies=may_read,
        response_model=Certificate,
    )
    def show(
        provider: ProviderName,
        certificate_id: str,
        output: Annotated[Literal["json", "pem"], Query(alias="format")] = "json",
    ) -> Certificate | PlainTextResponse:
        """One certificate, described as JSON or as PEM."""
        source = provider_of(app, provider)
        if output == "pem":
            download = supported(source.download, provider, "downloading")
            with direct():
                text = download(certificate_id)
            return PlainTextResponse(text, media_type="application/x-pem-file")
        describe = supported(source.describe, provider, "describing")
        with direct():
            return describe(certificate_id)

    @api.post("/v1/requests", dependencies=may_write, status_code=202)
    def create(request: Request, body: NewRequest, tasks: BackgroundTasks) -> RequestView:
        """Record a signing request. The same request twice returns the same record."""
        key = f"{REQUESTS}/{csr_fingerprint(body.csr)}"
        store = app.store()
        existing = load(store, key)
        if existing and existing.stage == "rejected":
            discard(store, existing)
        parent = load(store, f"{REQUESTS}/{body.renewal_of}") if body.renewal_of else None
        wanted = IssueRequest(
            common_name="",
            name=body.name,
            renewal_of=parent.reference if parent else body.renewal_of,
        )
        recorded = prepare(
            app.desk(), provider_of(app, body.provider), wanted, csr_pem=body.csr, key=key
        )
        with audit.acting(request.state.actor):
            audit.record(
                "certificate_requested",
                provider=recorded.provider,
                certificate=recorded.name,
                request=key,
            )
        tasks.add_task(work, key)
        return _view(recorded)

    @api.get("/v1/requests/{identifier}", dependencies=may_read)
    def status(identifier: str, tasks: BackgroundTasks) -> RequestView:
        """Where a request stands. Asking also moves it forward."""
        if not identifier.isalnum() or len(identifier) != 64:
            raise NotFoundError("no such request")
        recorded = load(app.store(), f"{REQUESTS}/{identifier}")
        if recorded is None:
            raise NotFoundError("no such request")
        if recorded.stage in {"pending", "submitted"}:
            tasks.add_task(work, recorded.key)
        return _view(recorded)

    @api.post("/v1/revocations", dependencies=may_revoke, status_code=204)
    def revoke(request: Request, body: Revocation) -> Response:
        """Revoke a certificate."""
        operation = supported(provider_of(app, body.provider).revoke, body.provider, "revoking")
        with direct():
            operation(body.certificate_id, body.reason, body.comment)
        with audit.acting(request.state.actor):
            audit.record(
                "certificate_revoked",
                provider=body.provider,
                certificate_id=body.certificate_id,
                reason=body.reason,
                request_id=request_id.get(),
            )
        return Response(status_code=204)

    @api.post("/v1/renewals", dependencies=may_write, status_code=202)
    def start_renewal(
        request: Request,
        body: NewRenewal,
        idempotency_key: Annotated[
            str | None, Header(min_length=1, max_length=200, pattern=PRINTABLE)
        ] = None,
    ) -> RenewalView:
        """Start a renewal run and answer at once. Ask for the result with its identifier.

        The same caller with the same ``Idempotency-Key`` gets the same run back.
        """
        for name in body.providers:
            provider_of(app, name)
        chosen = Selection(
            frozenset(map(safe_name, body.names)), frozenset(body.providers), body.force
        )
        actor: audit.Actor = request.state.actor
        identifier = run_identifier(actor, idempotency_key)
        return _run_view(runner.start(actor, chosen, identifier, body.dry_run))

    @api.get("/v1/renewals", dependencies=may_read)
    def list_renewals(
        provider: ProviderName | None = None,
        name: Annotated[str, Query(max_length=253)] = "",
        limit: Annotated[int, Query(ge=1, le=100)] = 30,
    ) -> RenewalList:
        """The history of renewal runs, optionally of one certificate."""
        wanted = safe_name(name) if name else ""
        found = history.runs(
            app.store(), app.runtime.now(), provider=provider or "", certificate=wanted
        )
        return RenewalList(items=[_run_view(run) for run in found[:limit]])

    @api.get("/v1/renewals/{identifier}", dependencies=may_read)
    def show_renewal(identifier: str) -> RenewalView:
        """One renewal run and what it did."""
        if not RUN_ID.fullmatch(identifier):
            raise NotFoundError("no such renewal run")
        return _run_view(history.find(app.store(), identifier, app.runtime.now()))

    @api.get("/v1/managed", dependencies=may_read)
    def list_managed() -> ManagedList:
        """The certificates certmesh keeps renewing."""
        views = [
            ManagedView(
                name=item.name,
                provider=item.provider,
                common_name=item.common_name,
                not_after=item.not_after,
                renew_from=due_from(app.settings.renewal, item),
                failure=item.failure,
            )
            for item in inventory(app.store())
        ]
        return ManagedList(items=sorted(views, key=lambda view: view.renew_from))

    metrics.register(_breaker_metrics(app))
    api.add_middleware(limit_body, max_bytes=settings.max_body_bytes)
    api.add_middleware(observe, registry=metrics)
    api.add_exception_handler(CertmeshError, _certmesh_problem)
    api.add_exception_handler(RequestValidationError, _validation_problem)
    return api


def _run_view(run: history.Run) -> RenewalView:
    return RenewalView.model_validate(
        {name: getattr(run, name) for name in RenewalView.model_fields}
    )


class MissingScopeError(CertmeshError):
    """The token is valid but lacks the scope for this operation."""


def provider_of(app: App, name: str) -> Provider:
    """The provider, or an answer the client can act on when it is not enabled here."""
    if name not in app.providers and not app.settings.remote.url:
        raise InputError(f"provider {name} is not enabled on this server")
    return app.provider(name)


def _gate(limit: int) -> Callable[[], AbstractContextManager[None]]:
    """Let only so many callers wait for an authority. The others are told to come back."""
    places = threading.BoundedSemaphore(limit)

    @contextmanager
    def enter() -> Iterator[None]:
        if not places.acquire(blocking=False):
            raise NotSentError("too many requests are waiting for an authority")
        try:
            yield
        finally:
            places.release()

    return enter


def supported[T](operation: T | None, provider: str, action: str) -> T:
    """The operation, or an error when the provider does not have it."""
    if operation is None:
        raise InputError(f"{provider} does not support {action} certificates")
    return operation


def capabilities(app: App, name: str) -> dict[str, bool]:
    """Which operations a provider supports."""
    provider = app.provider(name)
    return {
        "list": provider.list_certificates is not None,
        "describe": provider.describe is not None,
        "issue": provider.submit is not None,
        "download": provider.download is not None,
        "revoke": provider.revoke is not None,
    }


def _validator(app: App) -> Validate | None:
    settings = app.settings.api
    if not settings.auth.enabled:
        if not is_loopback(settings):
            raise ConfigurationError(
                "api.auth.enabled may be false only when api.host is a loopback address"
            )
        logger.warning("authentication is off, the API listens on a loopback address")
        return None
    upstream = make_upstream("identity-provider", app.settings.resilience, app.runtime)
    send = _any_host(requests.Session(), upstream, app)
    return make_validator(settings.auth, send, app.runtime)


def _any_host(session: requests.Session, upstream: Any, app: App) -> Any:
    """Key documents may live on another host than the issuer."""
    issuer = app.settings.api.auth.issuer

    def send(method: str, path: str, **options: Any) -> requests.Response:
        base = path if path.startswith("https://") else issuer
        return make_send(session, upstream, base, app.settings.http)(method, path, **options)

    return send


def is_loopback(settings: ApiSection) -> bool:
    """Whether the API is reachable from this machine only."""
    if settings.host == "localhost":
        return True
    try:
        return ipaddress.ip_address(settings.host).is_loopback
    except ValueError:
        return False


def _worker(app: App, metrics: CollectorRegistry) -> Callable[[str], None]:
    """Create the background step. One step per request runs at a time."""
    finished = Counter(
        "certmesh_requests_finished", "Finished requests.", ["provider", "stage"], registry=metrics
    )
    lock = threading.Lock()
    active: set[str] = set()
    asked: dict[str, float] = {}

    def claim(key: str) -> bool:
        now = app.runtime.monotonic()
        with lock:
            pause = app.settings.issuance.poll_interval_seconds
            full = len(active) >= app.settings.api.background_requests
            if full or key in active or now - asked.get(key, -math.inf) < pause:
                return False
            active.add(key)
            asked[key] = now
            return True

    def work(key: str) -> None:
        if not claim(key):
            return
        done = False
        try:
            recorded = load(app.store(), key)
            if recorded is None or recorded.stage in {"issued", "rejected"}:
                done = True
                return
            provider = app.provider(recorded.provider)
            result = advance(app.desk(), provider, recorded, refused=_keep_reason)
            after = result.stage
            done = after in {"issued", "rejected"}
            if done:
                finished.labels(recorded.provider, after).inc()
                audit.record(
                    f"certificate_{after}",
                    failed=after == "rejected",
                    provider=recorded.provider,
                    certificate=recorded.name,
                    certificate_id=result.certificate_id,
                    request=key,
                    reason=result.message,
                )
        except CertmeshError as exc:
            logger.warning("request not advanced", extra={"request": key, "reason": str(exc)})
        finally:
            with lock:
                active.discard(key)
                if done:
                    asked.pop(key, None)

    return work


def _keep_reason(desk: Desk, recorded: Recorded, reason: CertmeshError) -> None:
    """Replace a refused request by its reason, in one write."""
    save(desk, recorded, stage="rejected", message=explain(reason))


def _readiness(app: App) -> Callable[[], str]:
    lock = threading.Lock()
    checked_at = -math.inf
    problem = ""

    def ready() -> str:
        nonlocal checked_at, problem
        with lock:
            now = app.runtime.monotonic()
            if now - checked_at >= app.settings.api.readiness_interval_seconds:
                try:
                    with time_limit(now + app.settings.api.readiness_interval_seconds):
                        app.store().check()
                    problem = ""
                except CertmeshError as exc:
                    problem = explain(exc)
                    logger.warning("not ready", extra={"reason": problem})
                checked_at = now
            return problem

    return ready


@dataclass(frozen=True)
class Collector:
    """What the Prometheus client expects to register."""

    collect: Callable[[], list[GaugeMetricFamily]]


def _breaker_metrics(app: App) -> Collector:
    def collect() -> list[GaugeMetricFamily]:
        family = GaugeMetricFamily(
            "certmesh_circuit_breaker_state",
            "0 closed, 1 half open, 2 open.",
            labels=["upstream"],
        )
        for name, upstream in app.upstreams().items():
            family.add_metric([name], BREAKER_VALUES[upstream.breaker.state()])
        return [family]

    return Collector(collect)


def _view(recorded: Recorded) -> RequestView:
    return RequestView(
        id=recorded.key.removeprefix(f"{REQUESTS}/"),
        provider=recorded.provider,
        common_name=recorded.common_name,
        stage=recorded.stage,
        reference=recorded.reference,
        certificate_id=recorded.certificate_id,
        certificate_pem=recorded.certificate_pem,
        message=recorded.message,
    )


# The first matching type wins. Details of our own setup stay in the log.
PROBLEMS: tuple[tuple[type[CertmeshError], int, str], ...] = (
    (MissingScopeError, 403, "The token lacks the required scope"),
    (InputError, 422, ""),
    (ValidationError, 422, ""),
    (NotFoundError, 404, "Not found"),
    (ConflictError, 409, ""),
    (RejectedError, 422, ""),
    (OutcomeUnknownError, 502, "The outcome at the provider is unknown"),
    (TransientError, 503, "The provider is not available, try again later"),
    (ConfigurationError, 500, "The server is not configured for this operation"),
)


def _certmesh_problem(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, AuthenticationError):
        ours = not exc.code  # an upstream refusal carries the status it sent
        status, title = (401, str(exc)) if ours else (502, "The provider refused the server")
    else:
        status, title = next(
            ((code, text or str(exc)) for kind, code, text in PROBLEMS if isinstance(exc, kind)),
            (500, "Internal error"),
        )
    logger.warning(
        "request failed",
        extra={"status": status, "reason": explain(exc), "request_id": request_id.get()}
        if isinstance(exc, CertmeshError)
        else {},
    )
    headers: Mapping[str, str] = {}
    if status == 401:
        headers = {"WWW-Authenticate": "Bearer"}
    if isinstance(exc, TransientError):
        headers = {"Retry-After": str(math.ceil(exc.retry_after or 10))}
    return _problem(status, title, headers)


def _validation_problem(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    details = "; ".join(
        f"{'.'.join(str(part) for part in error['loc'][1:])}: {error['msg']}"
        for error in exc.errors()
    )
    return _problem(422, details, {})


def _problem(status: int, title: str, headers: Mapping[str, str]) -> JSONResponse:
    return JSONResponse(
        {"title": title, "status": status, "request_id": request_id.get()},
        status_code=status,
        headers=dict(headers),
        media_type="application/problem+json",
    )

"""HTTP boundary. Turns ``requests`` responses and exceptions into certmesh errors."""

from __future__ import annotations

import email.utils
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import requests
from urllib3.exceptions import (
    ConnectTimeoutError,
    HTTPError,
    MaxRetryError,
    NameResolutionError,
    NewConnectionError,
)

from certmesh import __version__
from certmesh.config import HttpSection
from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    NotFoundError,
    NotSentError,
    RejectedError,
    TransientError,
)
from certmesh.logs import redact
from certmesh.resilience import Runtime, Upstream, execute, time_left

MAX_DETAIL = 300
PIECE_BYTES = 65_536
NEVER_CONNECTED = (ConnectTimeoutError, NameResolutionError, NewConnectionError)


class Send(Protocol):
    """Send one request and return the successful response.

    ``hidden`` fills placeholders of the path. Logs and errors show the placeholder,
    so a confidential part of an address never gets there.
    ``accept`` recognises an answer that is returned although its status is an error.
    """

    def __call__(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, Any] | None = None,
        data: str | bytes | None = None,
        headers: Mapping[str, str] | None = None,
        idempotent: bool | None = None,
        hidden: Mapping[str, str] | None = None,
        accept: Callable[[requests.Response], bool] | None = None,
    ) -> requests.Response: ...


@dataclass(frozen=True, slots=True)
class Credentials:
    """Supplies request headers.

    ``invalidate`` forgets them and tells whether asking again could help.
    """

    headers: Callable[[], Mapping[str, str]]
    invalidate: Callable[[], bool]


def static_credentials(headers: Mapping[str, str]) -> Credentials:
    """Credentials that never change."""
    return Credentials(headers=lambda: headers, invalidate=lambda: False)


def cached_credentials(
    login: Callable[[], tuple[Mapping[str, str], float]], monotonic: Callable[[], float]
) -> Credentials:
    """Log in on first use and again when the token expires or is refused.

    ``login`` returns the headers and their lifetime in seconds.
    """
    cached: tuple[Mapping[str, str], float] | None = None

    def headers() -> Mapping[str, str]:
        nonlocal cached
        current = cached
        if current is None or monotonic() >= current[1]:
            values, lifetime = login()
            current = cached = (values, monotonic() + lifetime * 0.9)
        return current[0]

    def invalidate() -> bool:
        nonlocal cached
        cached = None
        return True

    return Credentials(headers=headers, invalidate=invalidate)


def verify_option(tls_verify: bool, ca_bundle: str) -> bool | str:
    """Value for the ``verify`` argument of ``requests``."""
    return (ca_bundle or True) if tls_verify else False


def make_send(
    session: requests.Session,
    upstream: Upstream,
    base_url: str,
    timeouts: HttpSection,
    *,
    verify: bool | str = True,
    credentials: Credentials | None = None,
    refresh_on: int = 401,
) -> Send:
    """Create the function that talks to one upstream."""
    if not base_url.startswith(("https://", "http://")):
        raise ConfigurationError(f"{upstream.name}: the address must start with https://")
    root = base_url.rstrip("/")
    origin = urlsplit(root)[:2]
    auth = credentials or static_credentials({})
    connect, read = timeouts.connect_timeout_seconds, timeouts.read_timeout_seconds
    # With less time than this an order could not wait for its answer.
    worthwhile = min(read, upstream.limits.operation_deadline_seconds / 2)

    def send(
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, Any] | None = None,
        data: str | bytes | None = None,
        headers: Mapping[str, str] | None = None,
        idempotent: bool | None = None,
        hidden: Mapping[str, str] | None = None,
        accept: Callable[[requests.Response], bool] | None = None,
    ) -> requests.Response:
        safe = method in {"GET", "HEAD", "LIST"} if idempotent is None else idempotent
        url = path if "://" in path else f"{root}/{path.lstrip('/')}"
        if urlsplit(url)[:2] != origin:  # credentials must not leave the upstream
            raise RejectedError(f"{upstream.name}: {url} is on another host")
        description = f"{upstream.name} {method} {urlsplit(url).path}"
        address = url
        for placeholder, value in (hidden or {}).items():
            address = address.replace(placeholder, quote(value, safe=""))

        def attempt(authorization: Mapping[str, str]) -> requests.Response:
            left = time_left(upstream.runtime)
            if not safe and left < worthwhile:
                raise NotSentError(f"{description}: not enough time is left to send this")
            try:
                response = session.request(
                    method,
                    address,
                    json=json,
                    params=params,
                    data=data,
                    headers={
                        "User-Agent": f"certmesh/{__version__}",
                        **authorization,
                        **(headers or {}),
                    },
                    timeout=(min(connect, left), min(read, left)),
                    verify=verify,
                    allow_redirects=False,
                    stream=True,
                )
            except requests.RequestException as exc:
                raise _from_exception(description, exc) from exc
            except OSError as exc:  # requests reports a missing CA bundle this way
                raise ConfigurationError(f"{description}: {exc}") from exc
            _read_body(description, response, upstream.runtime, timeouts.max_answer_bytes)
            if accept and accept(response):
                return response
            _raise_for_status(description, response, upstream.runtime.now())
            return response

        def run() -> requests.Response:
            authorization = auth.headers()
            return execute(
                upstream,
                lambda: attempt(authorization),
                idempotent=safe,
                description=description,
            )

        try:
            return run()
        except AuthenticationError as exc:
            if exc.code != str(refresh_on) or not auth.invalidate():
                raise
            try:
                return run()
            except CertmeshError as later:
                later.unclear = later.unclear or exc.unclear
                raise

    return send


def json_object(response: requests.Response) -> dict[str, Any]:
    """Parse a JSON object. A malformed body is a transient fault of the upstream."""
    try:
        body = response.json()
    except ValueError as exc:
        raise TransientError("the response is not valid JSON") from exc
    if not isinstance(body, dict):
        raise TransientError("the response is not a JSON object")
    return body


def _read_body(
    description: str, response: requests.Response, runtime: Runtime, max_bytes: int
) -> None:
    """Read the answer piece by piece.

    The timeout of ``requests`` covers each piece only, so an upstream that sends
    a byte now and then could hold a request for ever.
    """
    pieces: list[bytes] = []
    size = 0
    try:
        while piece := response.raw.read1(PIECE_BYTES, decode_content=True):
            pieces.append(piece)
            size += len(piece)
            if size > max_bytes:
                raise TransientError(f"{description}: the answer is larger than {max_bytes} bytes")
            if time_left(runtime) <= 0:
                raise TransientError(f"{description}: the answer took too long")
    except HTTPError as exc:
        raise TransientError(f"{description}: the answer broke off") from exc
    else:
        # requests has no public way to supply a body that was read elsewhere.
        response._content = b"".join(pieces)
        response._content_consumed = True  # type: ignore[attr-defined]
    finally:
        response.close()


def _certificate_refused(exc: BaseException) -> bool:
    """Whether a TLS failure is about the certificate, so nothing was sent."""
    current: Any = exc
    while isinstance(current, BaseException):
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        current = getattr(current, "reason", None) or next(iter(current.args), None)
    return False


def _from_exception(description: str, exc: requests.RequestException) -> Exception:
    if isinstance(exc, requests.exceptions.SSLError) and _certificate_refused(exc):
        return ConfigurationError(f"{description}: TLS verification failed, check the CA bundle")
    if isinstance(exc, requests.exceptions.InvalidURL | requests.exceptions.InvalidHeader):
        return ConfigurationError(f"{description}: {type(exc).__name__}")
    reason = exc.args[0] if exc.args else None
    cause = reason.reason if isinstance(reason, MaxRetryError) else reason
    unsent = isinstance(
        exc, requests.exceptions.ConnectTimeout | requests.exceptions.ProxyError
    ) or isinstance(cause, NEVER_CONNECTED)
    kind = "no connection" if unsent else type(exc).__name__
    return TransientError(f"{description}: {kind}", not_processed=unsent)


def _raise_for_status(description: str, response: requests.Response, now: datetime) -> None:
    status = response.status_code
    if 200 <= status < 300:
        return
    summary = f"{description}: HTTP {status}"
    detail = redact(" ".join(response.text.split()))[:MAX_DETAIL]
    if status in {401, 403}:
        raise AuthenticationError(f"{summary} {detail}".strip(), code=str(status))
    if status in {404, 410}:
        raise NotFoundError(f"{summary} {detail}".strip())
    if status == 429:
        raise TransientError(summary, not_processed=True, retry_after=_retry_after(response, now))
    if status == 408 or status >= 500:
        raise TransientError(summary, retry_after=_retry_after(response, now))
    raise RejectedError(f"{summary} {detail}".strip(), code=str(status))


def _retry_after(response: requests.Response, now: datetime) -> float | None:
    value = response.headers.get("Retry-After", "").strip()
    if value.isdigit():
        return float(value)
    try:
        moment = email.utils.parsedate_to_datetime(value)
    except ValueError:
        return None
    aware = moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    return max((aware - now).total_seconds(), 0.0)

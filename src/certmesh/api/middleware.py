"""ASGI middleware as plain functions."""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Awaitable, Callable, MutableMapping
from contextvars import ContextVar
from typing import Any
from uuid import uuid4

from prometheus_client import CollectorRegistry, Counter, Histogram

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
Asgi = Callable[[Scope, Receive, Send], Awaitable[None]]

logger = logging.getLogger(__name__)

METHODS = frozenset({"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"})
PROBES = frozenset({"/healthz", "/readyz"})

REQUEST_ID = re.compile(rb"[A-Za-z0-9._-]{8,128}")
SECURITY_HEADERS = [
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
]
request_id: ContextVar[str] = ContextVar("certmesh_request_id", default="")


def observe(app: Asgi, registry: CollectorRegistry) -> Asgi:
    """Give every request an identifier, log it and count it by route."""
    requests = Counter(
        "certmesh_http_requests",
        "Requests by route and status.",
        ["method", "route", "status"],
        registry=registry,
    )
    duration = Histogram(
        "certmesh_http_request_duration_seconds",
        "Time to the last byte.",
        ["method", "route"],
        registry=registry,
    )

    async def observed(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await app(scope, receive, send)
            return
        given = dict(scope["headers"]).get(b"x-request-id", b"")
        identifier = given if REQUEST_ID.fullmatch(given) else uuid4().hex.encode()
        token = request_id.set(identifier.decode())
        started = time.perf_counter()
        status = 500

        async def answer(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                extra = [(b"x-request-id", identifier), *SECURITY_HEADERS]
                message = {**message, "headers": [*message.get("headers", []), *extra]}
            await send(message)

        try:
            await app(scope, receive, answer)
        finally:
            elapsed = time.perf_counter() - started
            route = getattr(scope.get("route"), "path", "unmatched")
            # Invented methods must not create new time series.
            method = scope["method"] if scope["method"] in METHODS else "other"
            requests.labels(method, route, status).inc()
            duration.labels(method, route).observe(elapsed)
            level = logging.DEBUG if route in PROBES else logging.INFO
            logger.log(
                level,
                "request",
                extra={
                    "method": method,
                    "route": route,
                    "status": status,
                    "duration_ms": round(elapsed * 1000, 1),
                    "request_id": identifier.decode(),
                },
            )
            request_id.reset(token)

    return observed


def limit_body(app: Asgi, max_bytes: int) -> Asgi:
    """Refuse bodies above the limit, whatever the client declared."""

    async def limited(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await app(scope, receive, send)
            return
        body = b""
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return
            body += message.get("body", b"")
            if len(body) > max_bytes:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 413,
                        "headers": [(b"content-type", b"application/problem+json")],
                    }
                )
                problem = b'{"title": "The request body is too large", "status": 413}'
                await send({"type": "http.response.body", "body": problem})
                return
            if not message.get("more_body"):
                break
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await app(scope, replay, send)

    return limited

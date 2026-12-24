"""Bearer token validation for the REST API.

A request is refused unless its token is valid. There is no fallback.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from typing import Any

import jwt

from certmesh.config import ApiAuthSection
from certmesh.errors import AuthenticationError, CertmeshError, ConfigurationError
from certmesh.resilience import Runtime
from certmesh.transport import Send, json_object

logger = logging.getLogger(__name__)

# Asymmetric only. A symmetric algorithm would let a public key sign tokens.
ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"]
LEEWAY_SECONDS = 30
UNKNOWN_KEY_PAUSE_SECONDS = 30.0

Validate = Callable[[str], frozenset[str]]
Keys = Mapping[str, jwt.PyJWK]


def make_validator(settings: ApiAuthSection, send: Send, runtime: Runtime) -> Validate:
    """Create the function that turns a token into its scopes or raises."""
    if not settings.issuer.startswith("https://") or not settings.audience:
        raise ConfigurationError(
            "api.auth.issuer (CM_API_AUTH_ISSUER) must be an https address and "
            "api.auth.audience (CM_API_AUTH_AUDIENCE) must be set"
        )
    key_for = _key_source(settings, send, runtime)

    def validate(token: str) -> frozenset[str]:
        try:
            header = jwt.get_unverified_header(token)
            claims = jwt.decode(
                token,
                key_for(str(header.get("kid", ""))),
                algorithms=ALGORITHMS,
                audience=settings.audience,
                issuer=settings.issuer,
                leeway=LEEWAY_SECONDS,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"the token is not valid: {type(exc).__name__}") from exc
        value = claims.get(settings.scope_claim) or ()
        return frozenset(value.split() if isinstance(value, str) else map(str, value))

    return validate


def _key_source(
    settings: ApiAuthSection, send: Send, runtime: Runtime
) -> Callable[[str], jwt.PyJWK]:
    """Signing keys by identifier, kept while the identity provider is unreachable."""
    lock = threading.Lock()
    keys: Keys = {}
    fetched_at: float | None = None
    tried_at: float | None = None

    def refresh(now: float) -> None:
        nonlocal keys, fetched_at, tried_at
        tried_at = now
        discovery = json_object(send("GET", "/.well-known/openid-configuration"))
        address = str(discovery.get("jwks_uri", ""))
        if not address.startswith("https://"):
            raise ConfigurationError("the identity provider names no https address for its keys")
        keys = _parse(json_object(send("GET", address)))
        fetched_at = now

    def key_for(identifier: str) -> jwt.PyJWK:
        with lock:
            now = runtime.monotonic()
            age = float("inf") if fetched_at is None else now - fetched_at
            rested = tried_at is None or now - tried_at >= UNKNOWN_KEY_PAUSE_SECONDS
            if rested and (age >= settings.keys_ttl_seconds or identifier not in keys):
                try:
                    refresh(now)
                    age = 0.0
                except CertmeshError as exc:
                    logger.warning("signing keys unavailable", extra={"reason": str(exc)})
            if age > settings.keys_max_stale_seconds or identifier not in keys:
                raise AuthenticationError("the token is signed with an unknown key")
            return keys[identifier]

    return key_for


def _parse(document: dict[str, Any]) -> Keys:
    found: dict[str, jwt.PyJWK] = {}
    for item in document.get("keys", []):
        if item.get("use", "sig") != "sig" or "kid" not in item:
            continue
        try:
            found[item["kid"]] = jwt.PyJWK(item)
        except jwt.PyJWTError:
            logger.info("signing key skipped", extra={"key_id": item["kid"]})
    return found

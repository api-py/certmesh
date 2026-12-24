"""Bearer token validation for the REST API.

A request is refused unless its token is valid. There is no fallback.
"""

from __future__ import annotations

import logging
import math
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import jwt

from certmesh.config import ApiAuthSection
from certmesh.errors import AuthenticationError, CertmeshError, ConfigurationError, TransientError
from certmesh.resilience import Runtime, time_limit
from certmesh.transport import Send, json_object

logger = logging.getLogger(__name__)

# Asymmetric only. A symmetric algorithm would let a public key sign tokens.
ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"]
LEEWAY_SECONDS = 30
UNKNOWN_KEY_PAUSE_SECONDS = 30.0


@dataclass(frozen=True, slots=True)
class Caller:
    """Who sent a valid token, and what the token allows."""

    scopes: frozenset[str]
    user: str = ""
    user_name: str = ""


Validate = Callable[[str], Caller]
Keys = Mapping[str, jwt.PyJWK]


def make_validator(settings: ApiAuthSection, send: Send, runtime: Runtime) -> Validate:
    """Create the function that turns a token into its caller or raises."""
    if not settings.issuer.startswith("https://") or not settings.audience:
        raise ConfigurationError(
            "api.auth.issuer (CM_API_AUTH_ISSUER) must be an https address and "
            "api.auth.audience (CM_API_AUTH_AUDIENCE) must be set"
        )
    key_for = _key_source(settings, send, runtime)

    def validate(token: str) -> Caller:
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
        return Caller(
            frozenset(value.split() if isinstance(value, str) else map(str, value)),
            user=_first(claims, ("sub", "client_id", "azp")),
            user_name=_first(claims, settings.user_name_claims),
        )

    return validate


def _first(claims: Mapping[str, Any], names: Iterable[str]) -> str:
    return next((str(claims[name]) for name in names if claims.get(name)), "")


def _key_source(
    settings: ApiAuthSection, send: Send, runtime: Runtime
) -> Callable[[str], jwt.PyJWK]:
    """Signing keys by identifier, kept while the identity provider is unreachable."""
    refreshing = threading.Lock()
    keys: Keys = {}
    fetched_at = tried_at = -math.inf
    reachable = False

    def outdated(identifier: str) -> bool:
        now = runtime.monotonic()
        rested = now - tried_at >= UNKNOWN_KEY_PAUSE_SECONDS
        return rested and (now - fetched_at >= settings.keys_ttl_seconds or identifier not in keys)

    def refresh() -> None:
        nonlocal keys, fetched_at, tried_at, reachable
        started = runtime.monotonic()
        try:
            with time_limit(started + settings.keys_refresh_seconds):
                discovery = json_object(send("GET", "/.well-known/openid-configuration"))
                address = str(discovery.get("jwks_uri", ""))
                if not address.startswith("https://"):
                    raise ConfigurationError(
                        "the identity provider names no https address for its keys"
                    )
                keys = _parse(json_object(send("GET", address)))
                fetched_at, reachable = started, True
        except CertmeshError as exc:
            reachable = False
            logger.warning("signing keys unavailable", extra={"reason": str(exc)})
        finally:
            tried_at = runtime.monotonic()

    def key_for(identifier: str) -> jwt.PyJWK:
        # One caller refreshes. The others go on with the known keys and wait only without any.
        patience = 0.0 if keys else settings.keys_refresh_seconds
        if outdated(identifier) and refreshing.acquire(timeout=patience):
            try:
                if outdated(identifier):
                    refresh()
            finally:
                refreshing.release()
        found = keys.get(identifier)
        stale = runtime.monotonic() - fetched_at > settings.keys_max_stale_seconds
        if stale or (found is None and not reachable):
            # Not the fault of the token. A refusal could make a client give up its request.
            raise TransientError("the signing keys of the identity provider are unavailable")
        if found is None:
            raise AuthenticationError("the token is signed with an unknown key")
        return found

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

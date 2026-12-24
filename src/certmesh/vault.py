"""HashiCorp Vault: login and the key value engine."""

from __future__ import annotations

import base64
import json
import logging
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import boto3
import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import BotoCoreError

from certmesh.config import HttpSection, VaultSection
from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    ConflictError,
    NotFoundError,
    RejectedError,
)
from certmesh.resilience import Upstream, time_limit
from certmesh.transport import (
    Send,
    cached_credentials,
    json_object,
    make_send,
    verify_option,
)

STS_REQUEST = "Action=GetCallerIdentity&Version=2011-06-15"
UNLIMITED_SECONDS = 86_400.0
# A standby answers with an error status unless it is told that this is fine.
HEALTH = "/v1/sys/health?standbyok=true&perfstandbyok=true"
HEALTH_SECONDS = 5.0

logger = logging.getLogger(__name__)


def make_vault_send(
    settings: VaultSection,
    timeouts: HttpSection,
    secret: Callable[[str], str],
    upstream: Callable[[str], Upstream],
    region: str,
    signed_in: Callable[[str], None] = lambda _role: None,
) -> Send:
    """Create a Vault client that logs in on first use and again when needed.

    ``signed_in`` hears under which role, for the audit trail.
    """
    if not settings.url:
        raise ConfigurationError("vault.url (CM_VAULT_URL) is not set")
    session = requests.Session()
    verify = verify_option(settings.tls_verify, settings.ca_bundle)
    namespace = {"X-Vault-Namespace": settings.namespace} if settings.namespace else {}
    anonymous = make_send(session, upstream("vault-login"), settings.url, timeouts, verify=verify)

    def login() -> tuple[Mapping[str, str], float]:
        if settings.auth_method == "token":
            signed_in("token")
            return _headers(_required(secret, "CM_VAULT_TOKEN")), UNLIMITED_SECONDS
        path, hidden, body = _login_request(settings, secret, region)
        try:
            response = anonymous(
                "POST",
                f"/v1/auth/{path}",
                json=body,
                headers=namespace,
                idempotent=True,
                hidden=hidden,
            )
        except RejectedError as exc:
            raise AuthenticationError(str(exc)) from exc
        auth = json_object(response).get("auth") or {}
        if not auth.get("client_token"):
            raise AuthenticationError("vault: the login response contains no token")
        signed_in(_role(settings, auth.get("metadata") or {}))
        return _headers(auth["client_token"]), float(
            auth.get("lease_duration") or UNLIMITED_SECONDS
        )

    def _headers(token: str) -> Mapping[str, str]:
        return {"X-Vault-Token": token, "X-Vault-Request": "true", **namespace}

    main = upstream("vault")
    return make_send(
        session,
        main,
        settings.url,
        timeouts,
        verify=verify,
        credentials=cached_credentials(login, main.runtime.monotonic),
        refresh_on=403,
    )


def _role(settings: VaultSection, metadata: Mapping[str, Any]) -> str:
    """The identity Vault confirmed: method, mount and role or user."""
    names = ("role_name", "role", "username")
    role = next((str(metadata[name]) for name in names if metadata.get(name)), settings.auth_role)
    mount = settings.auth_mount or settings.auth_method
    return ":".join(part for part in (settings.auth_method, mount, role) if part)


def server_facts(
    settings: VaultSection, timeouts: HttpSection, upstream: Upstream
) -> dict[str, str]:
    """Version and name of the Vault server. Never fails, because this is only for the record."""
    try:
        send = make_send(
            requests.Session(),
            upstream,
            settings.url,
            timeouts,
            verify=verify_option(settings.tls_verify, settings.ca_bundle),
        )
        with time_limit(upstream.runtime.monotonic() + HEALTH_SECONDS):
            health = json_object(send("GET", HEALTH))
    except CertmeshError as exc:
        logger.info("vault version unknown", extra={"reason": str(exc)})
        return {"vault_version": "unknown"}
    return {
        "vault_version": str(health.get("version") or "unknown"),
        "vault_cluster": str(health.get("cluster_name") or ""),
    }


def kv_read(send: Send, settings: VaultSection, path: str) -> tuple[dict[str, Any], str] | None:
    """Read a secret and its version. ``None`` when it does not exist."""
    prefix = "data/" if settings.kv_version == 2 else ""
    try:
        body = json_object(send("GET", f"/v1/{settings.kv_mount}/{prefix}{path}"))
    except NotFoundError:
        return None
    data = body.get("data") or {}
    if settings.kv_version == 1:
        return data, ""
    return data.get("data") or {}, str((data.get("metadata") or {}).get("version", ""))


def kv_write(
    send: Send,
    settings: VaultSection,
    path: str,
    value: Mapping[str, Any],
    *,
    expected: str | None = None,
) -> str:
    """Write a secret. With ``expected`` the write succeeds only on that version."""
    if settings.kv_version == 1:
        send("POST", f"/v1/{settings.kv_mount}/{path}", json=value, idempotent=True)
        return ""
    options = {} if expected is None else {"options": {"cas": int(expected)}}
    try:
        response = send(
            "POST",
            f"/v1/{settings.kv_mount}/data/{path}",
            json={"data": value, **options},
            idempotent=True,
        )
    except RejectedError as exc:
        if "check-and-set" not in str(exc):
            raise
        current = kv_read(send, settings, path)
        if current and current[0] == value:  # an earlier attempt did get through
            return current[1]
        raise ConflictError(f"vault: {path} was changed by another process") from exc
    return str((json_object(response).get("data") or {}).get("version", ""))


def kv_delete(send: Send, settings: VaultSection, path: str) -> None:
    """Remove a secret with all of its versions."""
    prefix = "metadata/" if settings.kv_version == 2 else ""
    send("DELETE", f"/v1/{settings.kv_mount}/{prefix}{path}", idempotent=True)


def kv_list(send: Send, settings: VaultSection, path: str) -> list[str]:
    """Names directly below ``path``."""
    prefix = "metadata/" if settings.kv_version == 2 else ""
    try:
        body = json_object(send("LIST", f"/v1/{settings.kv_mount}/{prefix}{path}"))
    except NotFoundError:
        return []
    return [str(key) for key in (body.get("data") or {}).get("keys", [])]


def _login_request(
    settings: VaultSection, secret: Callable[[str], str], region: str
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Path, confidential parts of the path, and body."""
    method = settings.auth_method
    mount = settings.auth_mount or {"aws_iam": "aws"}.get(method, method)
    if method == "approle":
        role_id = _required(secret, "CM_VAULT_ROLE_ID")
        secret_id = _required(secret, "CM_VAULT_SECRET_ID")
        return f"{mount}/login", {}, {"role_id": role_id, "secret_id": secret_id}
    if method == "ldap":
        username = _required(secret, "CM_VAULT_USERNAME")
        password = _required(secret, "CM_VAULT_PASSWORD")
        return f"{mount}/login/<username>", {"<username>": username}, {"password": password}
    if not settings.auth_role:
        raise ConfigurationError(f"vault.auth_role (CM_VAULT_AUTH_ROLE) is required for {method}")
    if method == "kubernetes":
        try:
            token = Path(settings.kubernetes_token_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigurationError(
                f"vault: cannot read {settings.kubernetes_token_path}: {exc.strerror}"
            ) from exc
        return f"{mount}/login", {}, {"role": settings.auth_role, "jwt": token}
    return f"{mount}/login", {}, _signed_identity(settings, region)


def _signed_identity(settings: VaultSection, region: str) -> dict[str, Any]:
    """A signed GetCallerIdentity request, which Vault sends to AWS to learn who we are."""
    session = boto3.session.Session()
    signing_region = region or session.region_name or "us-east-1"
    url = f"https://sts.{signing_region}.amazonaws.com/"
    headers = {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
    if settings.aws_iam_server_id:
        headers["X-Vault-AWS-IAM-Server-ID"] = settings.aws_iam_server_id
    request = AWSRequest(method="POST", url=url, data=STS_REQUEST, headers=headers)
    try:
        credentials = session.get_credentials()
    except BotoCoreError as exc:
        raise AuthenticationError(f"vault: AWS credentials are unavailable: {exc}") from exc
    if credentials is None:
        raise AuthenticationError("vault: no AWS credentials were found")
    SigV4Auth(credentials, "sts", signing_region).add_auth(request)
    encoded = {
        "iam_request_url": url,
        "iam_request_body": STS_REQUEST,
        "iam_request_headers": json.dumps(dict(request.headers.items())),
    }
    return {
        "role": settings.auth_role,
        "iam_http_request_method": "POST",
        **{key: base64.b64encode(value.encode()).decode() for key, value in encoded.items()},
    }


def _required(secret: Callable[[str], str], name: str) -> str:
    value = secret(name)
    if not value:
        raise ConfigurationError(f"{name} is not set")
    return value

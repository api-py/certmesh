"""Composition root. Everything with a lifetime is created here, once.

``open_app`` is also the entry point for programs that embed certmesh. It
starts no threads, installs no signal handlers and leaves logging alone.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

from certmesh.aws import AwsCall, make_aws_call
from certmesh.config import Backend, ProviderName, Settings, load_settings, read_secret
from certmesh.delivery import (
    Destination,
    deliver,
    filesystem_destination,
    secrets_manager_destination,
    vault_destination,
)
from certmesh.errors import ConfigurationError
from certmesh.issuance import Desk
from certmesh.models import Bundle, Provider
from certmesh.providers.acm import AcmOperations, make_acm, make_acm_operations, make_acm_pca
from certmesh.providers.acme import dns_challenge, http_challenge, make_acme
from certmesh.providers.digicert import make_digicert
from certmesh.providers.vault_pki import make_vault_pki
from certmesh.providers.venafi import make_venafi, venafi_login
from certmesh.remote import make_remote_provider, remote_credentials
from certmesh.resilience import Runtime, Upstream, make_upstream, system_runtime
from certmesh.state import Store, filesystem_store, secrets_manager_store, vault_store
from certmesh.transport import (
    Send,
    cached_credentials,
    make_send,
    static_credentials,
    verify_option,
)
from certmesh.vault import kv_read, make_vault_send, server_facts


@dataclass(frozen=True, slots=True)
class App:
    """Everything certmesh can do with one configuration. Parts are made on first use."""

    settings: Settings
    runtime: Runtime
    provider: Callable[[str], Provider]
    providers: tuple[str, ...]
    acm: Callable[[], AcmOperations]
    store: Callable[[], Store]
    destinations: Callable[[], tuple[Destination, ...]]
    upstreams: Callable[[], dict[str, Upstream]]
    secret: Callable[[str], str]

    def desk(self) -> Desk:
        """What :mod:`certmesh.issuance` needs."""
        return Desk(self.store(), self.runtime, self.settings.issuance)

    def deliver(self, provider: str, name: str, bundle: Bundle) -> dict[str, str]:
        """Write a bundle to every configured destination."""
        policy = self.settings.output.success_policy
        return deliver(self.destinations(), policy, provider, name, bundle)


def open_app(
    settings: Settings | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    runtime: Runtime | None = None,
) -> App:
    """Create an application from ``settings`` or from the usual configuration layers."""
    env = os.environ if environ is None else environ
    config = settings or load_settings(environ=env)
    clock = runtime or system_runtime()
    known: dict[str, Upstream] = {}
    lock = threading.RLock()

    def secret(name: str) -> str:
        return read_secret(name, env)

    def upstream(name: str) -> Upstream:
        with lock:
            if name not in known:
                known[name] = make_upstream(name, _limits(config, name), clock)
            return known[name]

    region = config.aws.region or env.get("AWS_REGION", "")

    def aws(service: str) -> AwsCall:
        return make_aws_call(service, region, config.http, upstream(f"aws-{service}"))

    aws_call = _memoise(lock, aws)
    vault_role: dict[str, str] = {}
    vault = _once(
        lock,
        lambda: make_vault_send(
            config.vault,
            config.http,
            secret,
            upstream,
            region,
            signed_in=lambda role: vault_role.update(vault_role=role),
        ),
    )
    vault_server = _once(
        lock,
        lambda: server_facts(
            config.vault,
            config.http,
            make_upstream(
                "vault-health",
                config.resilience.model_copy(update={"max_attempts": 1}),
                clock,
            ),
        ),
    )

    def store() -> Store:
        state = config.state
        if state.backend == "vault":
            return vault_store(vault(), config.vault, state.vault_path)
        if state.backend == "secrets_manager":
            return secrets_manager_store(aws_call("secretsmanager"), state.secrets_manager_prefix)
        return filesystem_store(Path(state.filesystem_path).expanduser())

    def destination(kind: Backend) -> Destination:
        output = config.output
        if kind == "vault":
            return vault_destination(
                vault(), config.vault, output, lambda: {**vault_role, **vault_server()}
            )
        if kind == "secrets_manager":
            return secrets_manager_destination(
                aws_call("secretsmanager"), output.secrets_manager_prefix
            )
        base = Path(output.filesystem_path).expanduser()
        return filesystem_destination(base, output.filesystem_keep_versions)

    shared_store = _once(lock, store)
    makers: Mapping[str, Callable[[], Provider]] = {
        "digicert": lambda: make_digicert(
            _digicert_send(config, secret, vault, upstream("digicert")),
            config.digicert,
            *_patience(config, "digicert"),
        ),
        "venafi": lambda: make_venafi(
            _venafi_send(config, secret, vault, upstream),
            config.venafi,
            *_patience(config, "venafi"),
        ),
        "vault-pki": lambda: make_vault_pki(vault(), config.vault_pki),
        "acm": lambda: make_acm(aws_call("acm")),
        "acm-pca": lambda: make_acm_pca(aws_call("acm-pca"), config.acm_pca),
        "acme": lambda: make_acme(
            make_send(
                requests.Session(),
                upstream("acme"),
                config.acme.directory_url,
                config.http,
                verify=verify_option(True, config.acme.ca_bundle),
            ),
            config.acme,
            shared_store(),
            dns_challenge(
                aws_call("route53"),
                config.acme.hosted_zone_id,
                config.acme.dns_propagation_seconds,
                clock.sleep,
            )
            if config.acme.challenge == "dns-01"
            else http_challenge(config.acme.webroot),
        ),
    }
    remote = _once(lock, lambda: _remote_send(config, secret, upstream("certmesh-api")))

    def provider(name: str) -> Provider:
        if config.remote.url:
            return make_remote_provider(remote(), name)
        if name not in config.providers.enabled:
            enabled = ", ".join(config.providers.enabled) or "none"
            raise ConfigurationError(
                f"provider {name} is not enabled (enabled: {enabled}). "
                "Set providers.enabled or CM_PROVIDERS_ENABLED."
            )
        return makers[name]()

    return App(
        settings=config,
        runtime=clock,
        provider=_memoise(lock, provider),
        providers=config.providers.enabled,
        acm=_once(
            lock, lambda: make_acm_operations(aws_call("acm"), aws_call("route53"), config.acm)
        ),
        store=shared_store,
        destinations=_once(lock, lambda: tuple(map(destination, config.output.destinations))),
        upstreams=lambda: dict(known),
        secret=secret,
    )


def enabled_providers(settings: Settings) -> tuple[ProviderName, ...]:
    """Providers named in the configuration."""
    return settings.providers.enabled


def _limits(config: Settings, name: str) -> Any:
    if name not in {"venafi", "venafi-login"}:
        return config.resilience
    seconds = config.venafi.operation_deadline_seconds
    return config.resilience.model_copy(update={"operation_deadline_seconds": seconds})


def _patience(config: Settings, name: str) -> tuple[float, float]:
    """How long a submission may take, and when its outcome is settled at the authority."""
    timeouts = config.venafi if name == "venafi" else config.http
    limit = float(_limits(config, name).operation_deadline_seconds)
    return limit, limit + timeouts.read_timeout_seconds


def _digicert_send(
    config: Settings, secret: Callable[[str], str], vault: Callable[[], Send], upstream: Upstream
) -> Send:
    section = config.digicert

    def login() -> tuple[Mapping[str, str], float]:
        key = secret("CM_DIGICERT_API_KEY") or _from_vault(
            config, vault, section.api_key_vault_path, "api_key"
        )
        if not key:
            raise ConfigurationError(
                "CM_DIGICERT_API_KEY is not set and digicert.api_key_vault_path is empty"
            )
        return {"X-DC-DEVKEY": key}, 3600.0

    return make_send(
        requests.Session(),
        upstream,
        section.base_url,
        config.http,
        verify=verify_option(section.tls_verify, section.ca_bundle),
        credentials=cached_credentials(login, upstream.runtime.monotonic),
    )


def _venafi_send(
    config: Settings,
    secret: Callable[[str], str],
    vault: Callable[[], Send],
    upstream: Callable[[str], Upstream],
) -> Send:
    section = config.venafi
    if not section.base_url:
        raise ConfigurationError("venafi.base_url (CM_VENAFI_BASE_URL) is not set")
    session = requests.Session()
    verify = verify_option(section.tls_verify, section.ca_bundle)
    timeouts = config.http.model_copy(
        update={"read_timeout_seconds": section.read_timeout_seconds}
    )

    def account() -> tuple[str, str]:
        path = section.credentials_vault_path
        username = secret("CM_VENAFI_USERNAME") or _from_vault(config, vault, path, "username")
        password = secret("CM_VENAFI_PASSWORD") or _from_vault(config, vault, path, "password")
        if not username or not password:
            raise ConfigurationError(
                "CM_VENAFI_USERNAME and CM_VENAFI_PASSWORD are not set "
                "and venafi.credentials_vault_path is empty"
            )
        return username, password

    anonymous = make_send(
        session, upstream("venafi-login"), section.base_url, timeouts, verify=verify
    )
    main = upstream("venafi")
    login = venafi_login(anonymous, section, account)
    return make_send(
        session,
        main,
        section.base_url,
        timeouts,
        verify=verify,
        credentials=cached_credentials(login, main.runtime.monotonic),
    )


def _remote_send(config: Settings, secret: Callable[[str], str], upstream: Upstream) -> Send:
    timeouts = config.http.model_copy(
        update={"read_timeout_seconds": config.remote.read_timeout_seconds}
    )
    if config.remote.url.startswith("k8s://"):
        raise ConfigurationError("a k8s:// address works on the command line only")
    return make_send(
        requests.Session(),
        upstream,
        config.remote.url,
        timeouts,
        verify=verify_option(True, config.remote.ca_bundle),
        credentials=remote_credentials(secret)
        if secret("CM_REMOTE_TOKEN")
        else static_credentials({}),
    )


def _from_vault(config: Settings, vault: Callable[[], Send], path: str, field: str) -> str:
    if not path:
        return ""
    found = kv_read(vault(), config.vault, path)
    if found is None or not found[0].get(field):
        raise ConfigurationError(f"vault: {path} has no field {field}")
    return str(found[0][field])


def _once[T](lock: threading.RLock, make: Callable[[], T]) -> Callable[[], T]:
    """Call ``make`` on first use and return the same object ever after."""
    made: list[T] = []

    def get() -> T:
        with lock:
            if not made:
                made.append(make())
            return made[0]

    return get


def _memoise[T](lock: threading.RLock, make: Callable[[str], T]) -> Callable[[str], T]:
    """Like :func:`_once`, one object per name."""
    made: dict[str, T] = {}

    def get(name: str) -> T:
        with lock:
            if name not in made:
                made[name] = make(name)
            return made[name]

    return get

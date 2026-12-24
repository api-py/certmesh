"""Configuration: packaged defaults, then a file, then the environment.

The schema has no defaults of its own. They all live in ``defaults.yaml``, so a
key that exists in only one of the two places is an error.
"""

from __future__ import annotations

import difflib
import logging
import os
import types
import typing
from collections.abc import Iterator, Mapping
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as SchemaError

from certmesh.errors import ConfigurationError

logger = logging.getLogger(__name__)

ENV_PREFIX = "CM_"
SEARCH_PATH = (Path("certmesh.yaml"), Path("/etc/certmesh/certmesh.yaml"))
TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
FALSE_WORDS = frozenset({"0", "false", "no", "off"})
SECRET_NAMES = frozenset(
    {
        "CM_ACM_EXPORT_PASSPHRASE",
        "CM_DIGICERT_API_KEY",
        "CM_REMOTE_TOKEN",
        "CM_VAULT_PASSWORD",
        "CM_VAULT_ROLE_ID",
        "CM_VAULT_SECRET_ID",
        "CM_VAULT_TOKEN",
        "CM_VAULT_USERNAME",
        "CM_VENAFI_PASSWORD",
        "CM_VENAFI_USERNAME",
    }
)

ProviderName = Literal["digicert", "venafi", "vault-pki", "acm", "acm-pca", "acme"]
Backend = Literal["filesystem", "vault", "secrets_manager"]
KeyType = Literal["rsa-2048", "rsa-3072", "rsa-4096", "ec-p256", "ec-p384"]
Positive = Annotated[float, Field(gt=0)]
Count = Annotated[int, Field(ge=1)]
Port = Annotated[int, Field(ge=1, le=65535)]


class Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=False)


class ProvidersSection(Section):
    enabled: tuple[ProviderName, ...]


class ResilienceSection(Section):
    max_attempts: Count
    backoff_base_seconds: Positive
    backoff_max_seconds: Positive
    operation_deadline_seconds: Positive
    breaker_failure_threshold: Count
    breaker_recovery_seconds: Positive
    max_concurrent_requests: Count


class HttpSection(Section):
    connect_timeout_seconds: Positive
    read_timeout_seconds: Positive
    max_answer_bytes: Count


class SubjectSection(Section):
    organisation: str
    organisational_unit: str
    locality: str
    state: str
    country: Annotated[str, Field(pattern=r"^([A-Z]{2})?$")]


class IssuanceSection(Section):
    key_type: KeyType
    poll_interval_seconds: Positive
    max_wait_seconds: Positive
    doubt_seconds: Positive
    subject: SubjectSection


class RenewalSection(Section):
    remaining_fraction: Annotated[float, Field(gt=0, lt=1)]
    before_expiry_days: Annotated[int, Field(ge=1)] | None
    scope: Literal["managed", "discovered"]
    max_per_run: Count
    retry_after_seconds: Positive
    run_deadline_seconds: Positive
    pushgateway_url: Annotated[str, Field(pattern=r"^(https?://.+)?$")]
    pushgateway_instance: str


class StateSection(Section):
    backend: Backend
    filesystem_path: str
    vault_path: str
    secrets_manager_prefix: str
    request_retention_days: Count


class OutputSection(Section):
    destinations: Annotated[tuple[Backend, ...], Field(min_length=1)]
    success_policy: Literal["all", "any"]
    filesystem_path: str
    filesystem_keep_versions: Annotated[int, Field(ge=0)]
    vault_path: str
    secrets_manager_prefix: str


class VaultSection(Section):
    url: str
    namespace: str
    tls_verify: bool
    ca_bundle: str
    auth_method: Literal["token", "approle", "ldap", "kubernetes", "aws_iam"]
    auth_mount: str
    auth_role: str
    aws_iam_server_id: str
    kubernetes_token_path: str
    kv_mount: str
    kv_version: Annotated[int, Field(ge=1, le=2)]


class DigicertSection(Section):
    base_url: str
    tls_verify: bool
    ca_bundle: str
    api_key_vault_path: str
    product: Annotated[str, Field(pattern=r"^[a-z0-9_]*$")]
    organisation_id: int | None
    validity_days: Annotated[int, Field(ge=1, le=1095)]
    signature_hash: Literal["sha256", "sha384", "sha512"]
    payment_method: str
    skip_approval: bool


class VenafiSection(Section):
    base_url: str
    tls_verify: bool
    ca_bundle: str
    client_id: str
    scope: str
    credentials_vault_path: str
    read_timeout_seconds: Positive
    operation_deadline_seconds: Positive
    policy_dn: str
    approve_tickets: bool
    approval_reason: str


class VaultPkiSection(Section):
    mount: str
    role: str
    ttl: Annotated[str, Field(pattern=r"^\d+[smh]?$")]


class AwsSection(Section):
    region: str


class AcmSection(Section):
    key_algorithm: str
    validation_method: Literal["DNS", "EMAIL"]
    hosted_zone_id: Annotated[str, Field(pattern=r"^[A-Z0-9]*$")]


class AcmPcaSection(Section):
    ca_arn: str
    signing_algorithm: str
    validity_days: Count
    template_arn: str


class AcmeSection(Section):
    directory_url: str
    ca_bundle: str
    contact_email: str
    terms_accepted: bool
    challenge: Literal["http-01", "dns-01"]
    webroot: str
    hosted_zone_id: Annotated[str, Field(pattern=r"^[A-Z0-9]*$")]
    dns_propagation_seconds: Annotated[float, Field(ge=0)]


class RemoteSection(Section):
    url: str
    read_timeout_seconds: Positive
    ca_bundle: str


class ApiAuthSection(Section):
    enabled: bool
    issuer: str
    audience: str
    scope_claim: Literal["scope", "scp", "roles"]
    read_scope: str
    write_scope: str
    admin_scope: str
    keys_ttl_seconds: Positive
    keys_max_stale_seconds: Positive
    keys_refresh_seconds: Positive


class ApiSection(Section):
    host: str
    port: Port
    metrics_port: Port
    max_body_bytes: Count
    background_requests: Count
    direct_requests: Count
    shutdown_seconds: Count
    docs_enabled: bool
    readiness_interval_seconds: Positive
    auth: ApiAuthSection


class McpSection(Section):
    allow_changes: bool


class LoggingSection(Section):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"]
    format: Literal["json", "text"]


class Settings(Section):
    """The complete, validated configuration."""

    providers: ProvidersSection
    resilience: ResilienceSection
    http: HttpSection
    issuance: IssuanceSection
    renewal: RenewalSection
    state: StateSection
    output: OutputSection
    vault: VaultSection
    digicert: DigicertSection
    venafi: VenafiSection
    vault_pki: VaultPkiSection
    aws: AwsSection
    acm: AcmSection
    acm_pca: AcmPcaSection
    acme: AcmeSection
    remote: RemoteSection
    api: ApiSection
    mcp: McpSection
    logging: LoggingSection


def schema_keys(
    model: type[BaseModel] = Settings, prefix: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], Any]]:
    """Yield the path and the type of every leaf setting."""
    for name, field in model.model_fields.items():
        annotation = field.annotation
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            yield from schema_keys(annotation, (*prefix, name))
        else:
            yield (*prefix, name), annotation


def env_name(path: tuple[str, ...]) -> str:
    """Name of the environment variable that sets ``path``."""
    return ENV_PREFIX + "_".join(path).upper()


ENV_KEYS: Mapping[str, tuple[tuple[str, ...], Any]] = types.MappingProxyType(
    {env_name(path): (path, annotation) for path, annotation in schema_keys()}
)


def default_text() -> str:
    """The packaged defaults, comments included."""
    return files("certmesh").joinpath("defaults.yaml").read_text(encoding="utf-8")


def load_settings(
    config_file: str | Path | None = None, environ: Mapping[str, str] | None = None
) -> Settings:
    """Build the configuration from every layer and validate it."""
    env = os.environ if environ is None else environ
    chosen = _choose_file(config_file, env)
    merged = _merge(yaml.safe_load(default_text()), _read_file(chosen) if chosen else {})
    merged = _merge(merged, _from_environment(env))
    try:
        return Settings.model_validate(merged)
    except SchemaError as exc:
        problems = "; ".join(_describe(error) for error in exc.errors())
        source = f" ({chosen})" if chosen else ""
        raise ConfigurationError(f"Invalid configuration{source}: {problems}") from None


def read_secret(name: str, environ: Mapping[str, str] | None = None) -> str:
    """Read a secret from ``name``, or from the file that ``name``_FILE points to."""
    env = os.environ if environ is None else environ
    value = env.get(name, "").strip()
    path = env.get(f"{name}_FILE", "").strip()
    if value or not path:
        return value
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigurationError(f"{name}_FILE cannot be read: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"{name}_FILE is not UTF-8 text") from exc


def _choose_file(config_file: str | Path | None, env: Mapping[str, str]) -> Path | None:
    explicit = config_file or env.get("CM_CONFIG_FILE", "").strip()
    if explicit:
        return Path(explicit)
    return next((path for path in SEARCH_PATH if path.is_file()), None)


def _read_file(path: Path) -> dict[str, Any]:
    try:
        content = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigurationError(f"Cannot read {path}: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"{path} is not UTF-8 text") from exc
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"{path} is not valid YAML: {exc}") from exc
    if content is None:
        return {}
    if not isinstance(content, dict):
        raise ConfigurationError(f"{path} must contain a mapping at the top level")
    return content


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        current = merged.get(key)
        both = isinstance(current, dict) and isinstance(value, dict)
        merged[key] = _merge(current, value) if both else value  # type: ignore[arg-type]
    return merged


def _from_environment(env: Mapping[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name in sorted(key for key in env if key.startswith(ENV_PREFIX)):
        raw = env[name].strip()
        if name not in ENV_KEYS:
            _warn_unknown(name)
        elif raw:
            path, annotation = ENV_KEYS[name]
            node = result
            for part in path[:-1]:
                node = node.setdefault(part, {})
            node[path[-1]] = _parse(name, raw, annotation)
    return result


def _warn_unknown(name: str) -> None:
    if name == "CM_CONFIG_FILE" or name.removesuffix("_FILE") in SECRET_NAMES:
        return
    close = difflib.get_close_matches(name, [*ENV_KEYS, *SECRET_NAMES], n=1)
    hint = f" Did you mean {close[0]}?" if close else ""
    logger.warning("%s is not a certmesh setting and is ignored.%s", name, hint)


def _parse(name: str, raw: str, annotation: Any) -> Any:
    if annotation is bool:
        word = raw.lower()
        if word in TRUE_WORDS or word in FALSE_WORDS:
            return word in TRUE_WORDS
        raise ConfigurationError(f"{name} must be true or false, not {raw!r}")
    if typing.get_origin(annotation) is tuple:
        return [part.strip() for part in raw.split(",") if part.strip()]
    return raw


def _describe(error: Any) -> str:
    path = tuple(str(part) for part in error["loc"] if not isinstance(part, int))
    name = ".".join(path)
    if error["type"] == "extra_forbidden":
        known = {".".join(key) for key, _ in schema_keys()}
        close = difflib.get_close_matches(name, known, n=1)
        return f"{name} is not a known setting" + (f", did you mean {close[0]}?" if close else "")
    return f"{name} ({env_name(path)}): {error['msg']}"

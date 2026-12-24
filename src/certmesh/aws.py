"""AWS boundary. Turns botocore exceptions into certmesh errors."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    CredentialRetrievalError,
    EndpointConnectionError,
    HTTPClientError,
    NoCredentialsError,
    NoRegionError,
    PartialCredentialsError,
)

from certmesh import __version__
from certmesh.config import HttpSection
from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    NotFoundError,
    RejectedError,
    TransientError,
)
from certmesh.resilience import Upstream, execute

THROTTLED = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ThrottledException",
        "RequestLimitExceeded",
        "TooManyRequestsException",
        "PriorRequestNotComplete",
    }
)
REFUSED = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "ExpiredToken",
        "ExpiredTokenException",
        "InvalidClientTokenId",
        "InvalidSignatureException",
        "UnrecognizedClientException",
    }
)
MISSING = frozenset({"ResourceNotFoundException", "NoSuchHostedZone", "NoSuchChange"})
IN_PROGRESS = "RequestInProgressException"

# Performs one AWS operation: call("list_certificates", MaxItems=10)
AwsCall = Callable[..., dict[str, Any]]


def make_aws_call(service: str, region: str, timeouts: HttpSection, upstream: Upstream) -> AwsCall:
    """Create the function that talks to one AWS service.

    Retries belong to :mod:`certmesh.resilience`, so those of botocore are off.
    """
    config = Config(
        connect_timeout=timeouts.connect_timeout_seconds,
        read_timeout=timeouts.read_timeout_seconds,
        retries={"total_max_attempts": 1},
        user_agent_extra=f"certmesh/{__version__}",
    )
    try:
        client = boto3.session.Session().client(service, region_name=region or None, config=config)
    except NoRegionError as exc:
        raise ConfigurationError(
            "no AWS region: set aws.region (CM_AWS_REGION) or AWS_REGION"
        ) from exc
    except BotoCoreError as exc:
        raise ConfigurationError(f"aws {service}: {exc}") from exc

    def call(operation: str, *, idempotent: bool = True, **parameters: Any) -> dict[str, Any]:
        description = f"aws {service} {operation}"

        def attempt() -> dict[str, Any]:
            try:
                response: dict[str, Any] = getattr(client, operation)(**parameters)
            except ClientError as exc:
                raise _from_client_error(description, exc) from exc
            except BotoCoreError as exc:
                raise _from_botocore(description, exc) from exc
            return response

        return execute(upstream, attempt, idempotent=idempotent, description=description)

    return call


def _from_client_error(description: str, exc: ClientError) -> CertmeshError:
    error = exc.response.get("Error", {})
    code = str(error.get("Code", ""))
    status = int(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0))
    message = f"{description}: {code} {error.get('Message', '')}".strip()
    if code in THROTTLED:
        return TransientError(message, not_processed=True, code=code)
    if code == IN_PROGRESS or status >= 500:
        return TransientError(message, code=code)
    if code in REFUSED:
        return AuthenticationError(message, code=code)
    if code in MISSING:
        return NotFoundError(message, code=code)
    return RejectedError(message, code=code)


def _from_botocore(description: str, exc: BotoCoreError) -> CertmeshError:
    if isinstance(exc, NoCredentialsError | PartialCredentialsError):
        return AuthenticationError(f"{description}: no AWS credentials were found")
    if isinstance(exc, CredentialRetrievalError):
        return TransientError(f"{description}: {exc}", not_processed=True)
    if isinstance(exc, ConnectTimeoutError | EndpointConnectionError):
        return TransientError(f"{description}: no connection", not_processed=True)
    if isinstance(exc, HTTPClientError):
        return TransientError(f"{description}: {type(exc).__name__}")
    return ConfigurationError(f"{description}: {exc}")

"""
certmesh.acm_client
====================

AWS Certificate Manager (ACM) client supporting the full lifecycle for
both **public ACM certificates** and **private CA certificates** (ACM-PCA).

Public ACM operations
---------------------
* ``request_certificate``   -- Request a new public TLS certificate.
* ``describe_certificate``  -- Get full details of a certificate by ARN.
* ``list_certificates``     -- List certificates with optional status filter.
* ``export_certificate``    -- Export cert + private key (encrypted).
* ``delete_certificate``    -- Delete a certificate from ACM.
* ``renew_certificate``     -- Trigger renewal of an eligible managed cert.
* ``get_validation_records`` -- Extract DNS/email validation records.
* ``wait_for_issuance``     -- Poll until certificate is ISSUED or timeout.

Private CA operations (ACM-PCA)
-------------------------------
* ``issue_private_certificate``  -- Issue a certificate from an AWS Private CA.
* ``get_private_certificate``    -- Retrieve a private CA-issued certificate.
* ``revoke_private_certificate`` -- Revoke a private CA certificate.
* ``list_private_certificates``  -- List certificates issued by a private CA.

References
----------
* ACM API:     https://docs.aws.amazon.com/acm/latest/APIReference/
* ACM-PCA API: https://docs.aws.amazon.com/privateca/latest/APIReference/

Protocol
--------
All ACM API calls are HTTP POST to ``https://acm.{region}.amazonaws.com/``
with ``Content-Type: application/x-amz-json-1.1``.  Operations are
specified via the ``X-Amz-Target`` header using
``CertificateManager.{OperationName}``.

Authentication uses SigV4 (``aws4_request``); service name for signing is
``acm``.  boto3 handles signing automatically.

Error handling
--------------
All ACM errors surface as HTTP 400 with ``botocore.exceptions.ClientError``.
Retryable error codes: ``ThrottlingException``, ``RequestInProgressException``,
``ConflictException``.  Non-retryable: ``ResourceNotFoundException``,
``InvalidArnException``, ``ResourceInUseException``, ``InvalidStateException``.

Certificate validity
--------------------
From 15 March 2026 (SC-081 / CA/Browser Forum), maximum publicly trusted
TLS certificate validity is 398 days.  ACM-issued certificates now have a
maximum validity of 395 days.

ExportCertificate
-----------------
As of June 17, 2025, ACM public certificates can also be exported.
Certificates created before that date cannot be exported.
Private CA certificates have always been exportable.
"""

from __future__ import annotations

import functools
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import boto3
import botocore.exceptions

from certmesh import JsonDict
from certmesh import certificate_utils as cu
from certmesh.certificate_utils import CertificateBundle
from certmesh.exceptions import (
    ACMError,
    ACMExportError,
    ACMPrivateCAError,
    ACMRequestError,
    ACMValidationError,
)

logger = logging.getLogger(__name__)


# =============================================================================
# Constants
# =============================================================================

_VALID_KEY_ALGORITHMS: frozenset[str] = frozenset(
    {
        "RSA_2048",
        "RSA_3072",
        "RSA_4096",
        "EC_prime256v1",
        "EC_secp384r1",
        "EC_secp521r1",
    }
)

_VALID_VALIDATION_METHODS: frozenset[str] = frozenset({"DNS", "EMAIL"})

_PRIVATE_CA_ARN_REQUIRED_MSG = (
    "Private CA ARN is required.  Set acm.private_ca.ca_arn in the "
    "config or pass ca_arn explicitly."
)

_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {
        "ISSUED",
        "FAILED",
        "REVOKED",
        "EXPIRED",
        "VALIDATION_TIMED_OUT",
    }
)


# =============================================================================
# Data models
# =============================================================================


@dataclass(slots=True, frozen=True)
class ACMCertificateSummary:
    """Lightweight summary returned by ``list_certificates``."""

    certificate_arn: str
    domain_name: str
    status: str
    key_algorithm: str
    type: str
    in_use: bool
    not_after: datetime | None = None
    not_before: datetime | None = None


@dataclass(slots=True, frozen=True)
class ACMCertificateDetail:
    """Full detail returned by ``describe_certificate``."""

    certificate_arn: str
    domain_name: str
    subject_alternative_names: list[str] = field(default_factory=list)
    status: str = ""
    type: str = ""
    key_algorithm: str = ""
    serial: str = ""
    issuer: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    created_at: datetime | None = None
    renewal_eligibility: str = ""
    in_use_by: list[str] = field(default_factory=list)
    failure_reason: str = ""
    raw: JsonDict = field(default_factory=dict, repr=False)


@dataclass(slots=True, frozen=True)
class ACMValidationRecord:
    """A single DNS or email validation record for a pending certificate."""

    domain_name: str
    validation_method: str
    validation_status: str
    # DNS validation fields
    resource_record_name: str = ""
    resource_record_type: str = ""
    resource_record_value: str = ""
    # Email validation fields
    validation_emails: list[str] = field(default_factory=list)


# =============================================================================
# Helpers
# =============================================================================


def arn_short_id(arn: str) -> str:
    """Extract the UUID portion from an ACM certificate ARN.

    Example::

        >>> arn_short_id("arn:aws:acm:us-east-1:123456789012:certificate/abcd-1234")
        'abcd-1234'
    """
    parts = arn.rsplit("/", 1)
    return parts[-1] if len(parts) == 2 else arn


def _boto_error_code(exc: botocore.exceptions.ClientError) -> str:
    """Return the AWS error code from a botocore ClientError."""
    return exc.response.get("Error", {}).get("Code", "Unknown")


def _boto_error_message(exc: botocore.exceptions.ClientError) -> str:
    """Return the AWS error message from a botocore ClientError."""
    return exc.response.get("Error", {}).get("Message", str(exc))


# =============================================================================
# Client construction
# =============================================================================


@functools.lru_cache(maxsize=16)
def _cached_acm_client(region: str | None) -> Any:
    """Return a cached boto3 ACM client for *region*.

    boto3 clients are thread-safe; creating one per region once and
    reusing it avoids the overhead of repeated credential lookups and
    connection setup (Issue #22).
    """
    kwargs: dict[str, Any] = {}
    if region:
        kwargs["region_name"] = region
    return boto3.client("acm", **kwargs)


@functools.lru_cache(maxsize=16)
def _cached_acm_pca_client(region: str | None) -> Any:
    """Return a cached boto3 ACM-PCA client for *region* (Issue #22)."""
    kwargs: dict[str, Any] = {}
    if region:
        kwargs["region_name"] = region
    return boto3.client("acm-pca", **kwargs)


def _build_acm_client(acm_cfg: JsonDict) -> Any:
    """Return a boto3 ACM client, reusing a cached instance per region."""
    region: str | None = acm_cfg.get("region") or None
    return _cached_acm_client(region)


def _build_acm_pca_client(acm_cfg: JsonDict) -> Any:
    """Return a boto3 ACM-PCA client, reusing a cached instance per region."""
    region: str | None = acm_cfg.get("region") or None
    return _cached_acm_pca_client(region)


# =============================================================================
# Public ACM: request_certificate
# =============================================================================


def _resolve_request_params(
    acm_cfg: JsonDict,
    domain_name: str,
    subject_alternative_names: list[str] | None,
    validation_method: str | None,
    key_algorithm: str | None,
    idempotency_token: str | None,
    tags: list[JsonDict] | None,
) -> tuple[JsonDict, str, str]:
    """Resolve effective values and build the API parameter dict for ``RequestCertificate``.

    Returns:
        A tuple of ``(params, effective_validation, effective_algorithm)``.

    Raises:
        ACMRequestError: If validation method or key algorithm is invalid.
    """
    cert_cfg: JsonDict = acm_cfg.get("certificate", {})
    effective_validation = validation_method or cert_cfg.get("validation_method", "DNS")
    effective_algorithm = key_algorithm or cert_cfg.get("key_algorithm", "RSA_2048")

    if effective_validation not in _VALID_VALIDATION_METHODS:
        raise ACMRequestError(
            f"Invalid validation method '{effective_validation}'. "
            f"Supported: {sorted(_VALID_VALIDATION_METHODS)}"
        )
    if effective_algorithm not in _VALID_KEY_ALGORITHMS:
        raise ACMRequestError(
            f"Invalid key algorithm '{effective_algorithm}'. "
            f"Supported: {sorted(_VALID_KEY_ALGORITHMS)}"
        )

    params: JsonDict = {
        "DomainName": domain_name,
        "ValidationMethod": effective_validation,
        "KeyAlgorithm": effective_algorithm,
    }

    if subject_alternative_names:
        params["SubjectAlternativeNames"] = subject_alternative_names

    token = idempotency_token or cert_cfg.get("idempotency_token")
    if token:
        params["IdempotencyToken"] = token

    if tags:
        params["Tags"] = tags

    return params, effective_validation, effective_algorithm


def request_certificate(
    acm_cfg: JsonDict,
    domain_name: str,
    *,
    subject_alternative_names: list[str] | None = None,
    validation_method: str | None = None,
    key_algorithm: str | None = None,
    idempotency_token: str | None = None,
    tags: list[JsonDict] | None = None,
) -> str:
    """Request a new public TLS certificate via ACM.

    Spec reference: ``CertificateManager.RequestCertificate``

    Args:
        acm_cfg: The ``acm`` section of the application config.
        domain_name: Primary fully-qualified domain name for the certificate.
        subject_alternative_names: Optional additional SANs.
        validation_method: ``"DNS"`` or ``"EMAIL"``.  Defaults to config value.
        key_algorithm: Key algorithm (e.g. ``"RSA_2048"``, ``"EC_prime256v1"``).
        idempotency_token: Optional idempotency token for the request.
        tags: Optional list of ``{"Key": ..., "Value": ...}`` tag dicts.

    Returns:
        The ARN of the newly requested certificate.

    Raises:
        ACMRequestError: If the ACM request fails.
    """
    params, effective_validation, effective_algorithm = _resolve_request_params(
        acm_cfg,
        domain_name,
        subject_alternative_names,
        validation_method,
        key_algorithm,
        idempotency_token,
        tags,
    )

    client = _build_acm_client(acm_cfg)
    try:
        response = client.request_certificate(**params)
    except botocore.exceptions.ClientError as exc:
        raise ACMRequestError(
            f"ACM request_certificate failed for domain '{domain_name}': "
            f"[{_boto_error_code(exc)}] {_boto_error_message(exc)}"
        ) from exc

    cert_arn = response.get("CertificateArn")
    if not cert_arn:
        raise ACMRequestError(
            f"ACM request_certificate response missing 'CertificateArn' "
            f"for domain '{domain_name}'."
        )
    logger.info(
        "ACM: requested certificate.",
        extra={
            "domain": domain_name,
            "arn": cert_arn,
            "algorithm": effective_algorithm,
            "validation": effective_validation,
        },
    )
    return cert_arn


# =============================================================================
# Public ACM: describe_certificate
# =============================================================================


def _parse_certificate_detail(cert: JsonDict, certificate_arn: str) -> ACMCertificateDetail:
    """Build an ``ACMCertificateDetail`` from the raw API ``Certificate`` dict."""
    return ACMCertificateDetail(
        certificate_arn=cert.get("CertificateArn", certificate_arn),
        domain_name=cert.get("DomainName", ""),
        subject_alternative_names=cert.get("SubjectAlternativeNames", []),
        status=cert.get("Status", ""),
        type=cert.get("Type", ""),
        key_algorithm=cert.get("KeyAlgorithm", ""),
        serial=cert.get("Serial", ""),
        issuer=cert.get("Issuer", ""),
        not_before=cert.get("NotBefore"),
        not_after=cert.get("NotAfter"),
        created_at=cert.get("CreatedAt"),
        renewal_eligibility=cert.get("RenewalEligibility", ""),
        in_use_by=cert.get("InUseBy", []),
        failure_reason=cert.get("FailureReason", ""),
        raw=cert,
    )


def describe_certificate(
    acm_cfg: JsonDict,
    certificate_arn: str,
) -> ACMCertificateDetail:
    """Get full details of a certificate by ARN.

    Spec reference: ``CertificateManager.DescribeCertificate``

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to describe.

    Returns:
        An ``ACMCertificateDetail`` dataclass with all certificate metadata.

    Raises:
        ACMError: If the describe call fails.
    """
    client = _build_acm_client(acm_cfg)
    try:
        response = client.describe_certificate(CertificateArn=certificate_arn)
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        raise ACMError(
            f"ACM describe_certificate failed for '{certificate_arn}': "
            f"[{code}] {_boto_error_message(exc)}"
        ) from exc

    cert: JsonDict = response.get("Certificate", {})
    detail = _parse_certificate_detail(cert, certificate_arn)

    logger.debug(
        "ACM: described certificate.",
        extra={"arn": certificate_arn, "status": detail.status, "domain": detail.domain_name},
    )
    return detail


# =============================================================================
# Public ACM: list_certificates
# =============================================================================


def list_certificates(
    acm_cfg: JsonDict,
    *,
    statuses: list[str] | None = None,
    max_items: int | None = None,
) -> list[ACMCertificateSummary]:
    """List certificates with optional status filter.

    Spec reference: ``CertificateManager.ListCertificates``

    Automatically handles pagination to return all matching certificates
    up to *max_items* (or all if *max_items* is ``None``).

    Args:
        acm_cfg: The ``acm`` section of the application config.
        statuses: Optional list of statuses to filter by (e.g.
            ``["ISSUED", "PENDING_VALIDATION"]``).
        max_items: Optional cap on the number of results returned.

    Returns:
        List of ``ACMCertificateSummary`` objects.

    Raises:
        ACMError: If the list call fails.
    """
    client = _build_acm_client(acm_cfg)
    params: JsonDict = {}
    if statuses:
        params["CertificateStatuses"] = statuses

    summaries: list[ACMCertificateSummary] = []
    try:
        paginator = client.get_paginator("list_certificates")
        page_iterator = paginator.paginate(**params)
        for page in page_iterator:
            for item in page.get("CertificateSummaryList", []):
                summary = ACMCertificateSummary(
                    certificate_arn=item.get("CertificateArn", ""),
                    domain_name=item.get("DomainName", ""),
                    status=item.get("Status", ""),
                    key_algorithm=item.get("KeyAlgorithm", ""),
                    type=item.get("Type", ""),
                    in_use=bool(item.get("InUse", False)),
                    not_after=item.get("NotAfter"),
                    not_before=item.get("NotBefore"),
                )
                summaries.append(summary)
                if max_items is not None and len(summaries) >= max_items:
                    logger.debug(
                        "ACM: reached max_items while listing certificates.",
                        extra={"max_items": max_items},
                    )
                    return summaries
    except botocore.exceptions.ClientError as exc:
        raise ACMError(
            f"ACM list_certificates failed: [{_boto_error_code(exc)}] {_boto_error_message(exc)}"
        ) from exc

    logger.info("ACM: listed certificates.", extra={"count": len(summaries)})
    return summaries


# =============================================================================
# Public ACM: export_certificate
# =============================================================================


def _parse_export_response(response: JsonDict, certificate_arn: str) -> CertificateBundle:
    """Validate and assemble a ``CertificateBundle`` from an ``ExportCertificate`` response.

    Raises:
        ACMExportError: If the response is missing required PEM material.
    """
    cert_pem_str: str = response.get("Certificate", "")
    key_pem_str: str = response.get("PrivateKey", "")
    chain_pem_str: str = response.get("CertificateChain", "")

    if not cert_pem_str:
        raise ACMExportError(f"ACM export returned empty certificate for '{certificate_arn}'.")
    if not key_pem_str:
        raise ACMExportError(f"ACM export returned empty private key for '{certificate_arn}'.")

    # ACM returns the private key already PEM-encoded (decrypted by the
    # service using the passphrase we provided).  We can use it directly.
    cert_pem = cert_pem_str.encode("utf-8")
    key_pem = key_pem_str.encode("utf-8")
    chain_pem = chain_pem_str.encode("utf-8") if chain_pem_str else None

    short_id = arn_short_id(certificate_arn)
    return cu.assemble_bundle(
        cert_pem=cert_pem,
        private_key_pem=key_pem,
        chain_pem=chain_pem,
        source_id=short_id,
    )


def export_certificate(
    acm_cfg: JsonDict,
    certificate_arn: str,
    passphrase: bytes,
) -> CertificateBundle:
    """Export a certificate and its private key from ACM.

    Spec reference: ``CertificateManager.ExportCertificate``

    ACM encrypts the private key with the provided *passphrase* before
    returning it.  This function decrypts the key and assembles a
    ``CertificateBundle``.

    Note:
        As of June 17, 2025, ACM public certificates can also be
        exported.  Public certificates created before that date cannot
        be exported.  Private CA certificates have always been
        exportable.  The passphrase must be 4-128 ASCII characters
        (excluding ``#``, ``$``, ``%``).

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to export.
        passphrase: Passphrase used to encrypt/decrypt the private key
            (bytes).  Must be between 4 and 128 characters.

    Returns:
        A ``CertificateBundle`` containing certificate, private key, and
        chain PEM material.

    Raises:
        ACMExportError: If the export call fails or the response is
            missing expected material.
    """
    if not passphrase or len(passphrase) < 4:
        raise ACMExportError("Passphrase for ACM export must be at least 4 bytes.")

    client = _build_acm_client(acm_cfg)
    try:
        response = client.export_certificate(
            CertificateArn=certificate_arn,
            Passphrase=passphrase,
        )
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        raise ACMExportError(
            f"ACM export_certificate failed for '{certificate_arn}': "
            f"[{code}] {_boto_error_message(exc)}"
        ) from exc

    bundle = _parse_export_response(response, certificate_arn)

    logger.info(
        "ACM: exported certificate.",
        extra={
            "arn": certificate_arn,
            "common_name": bundle.common_name,
            "serial": bundle.serial_number,
        },
    )
    return bundle


# =============================================================================
# Public ACM: delete_certificate
# =============================================================================


def delete_certificate(
    acm_cfg: JsonDict,
    certificate_arn: str,
) -> None:
    """Delete a certificate from ACM.

    Spec reference: ``CertificateManager.DeleteCertificate``
    The certificate must not be associated with any AWS resource
    (``ResourceInUseException``).

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to delete.

    Raises:
        ACMError: If the delete call fails (e.g. certificate is in use).
    """
    client = _build_acm_client(acm_cfg)
    try:
        client.delete_certificate(CertificateArn=certificate_arn)
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        raise ACMError(
            f"ACM delete_certificate failed for '{certificate_arn}': "
            f"[{code}] {_boto_error_message(exc)}"
        ) from exc

    logger.info("ACM: deleted certificate.", extra={"arn": certificate_arn})


# =============================================================================
# Public ACM: renew_certificate
# =============================================================================


def renew_certificate(
    acm_cfg: JsonDict,
    certificate_arn: str,
) -> None:
    """Trigger renewal of an eligible managed certificate.

    Spec reference: ``CertificateManager.RenewCertificate``

    Only certificates that are eligible for managed renewal (i.e. those
    originally requested through ACM) can be renewed via this API.
    ACM begins auto-renewal 60 days before expiry for DNS-validated
    certificates associated with at least one AWS resource.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to renew.

    Raises:
        ACMError: If the renewal call fails.
    """
    client = _build_acm_client(acm_cfg)
    try:
        client.renew_certificate(CertificateArn=certificate_arn)
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        raise ACMError(
            f"ACM renew_certificate failed for '{certificate_arn}': "
            f"[{code}] {_boto_error_message(exc)}"
        ) from exc

    logger.info("ACM: triggered renewal for certificate.", extra={"arn": certificate_arn})


# =============================================================================
# Public ACM: get_validation_records
# =============================================================================


def get_validation_records(
    acm_cfg: JsonDict,
    certificate_arn: str,
) -> list[ACMValidationRecord]:
    """Extract DNS/email validation records from a pending certificate.

    Spec reference: ``CertificateManager.DescribeCertificate`` ->
    ``DomainValidationOptions[].ResourceRecord``

    Useful for programmatically creating Route 53 records or notifying
    administrators of the email validation addresses.  For DNS
    validation, the CNAME record must remain present for the lifetime
    of the certificate to enable managed automatic renewal.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate (typically in
            ``PENDING_VALIDATION`` status).

    Returns:
        List of ``ACMValidationRecord`` objects, one per domain.

    Raises:
        ACMValidationError: If the describe call fails or no validation
            options are present.
    """
    try:
        detail = describe_certificate(acm_cfg, certificate_arn)
    except ACMError as exc:
        raise ACMValidationError(
            f"Failed to retrieve validation records for '{certificate_arn}': {exc}"
        ) from exc

    domain_validations: list[JsonDict] = detail.raw.get("DomainValidationOptions", [])
    if not domain_validations:
        raise ACMValidationError(
            f"No DomainValidationOptions found for certificate '{certificate_arn}'. "
            f"Current status: {detail.status}."
        )

    records: list[ACMValidationRecord] = []
    for dv in domain_validations:
        rr = dv.get("ResourceRecord", {})
        record = ACMValidationRecord(
            domain_name=dv.get("DomainName", ""),
            validation_method=dv.get("ValidationMethod", ""),
            validation_status=dv.get("ValidationStatus", ""),
            resource_record_name=rr.get("Name", ""),
            resource_record_type=rr.get("Type", ""),
            resource_record_value=rr.get("Value", ""),
            validation_emails=dv.get("ValidationEmails", []),
        )
        records.append(record)

    logger.info(
        "ACM: retrieved validation records.",
        extra={"count": len(records), "arn": certificate_arn},
    )
    return records


# =============================================================================
# Public ACM: wait_for_issuance
# =============================================================================


def _resolve_polling_params(
    acm_cfg: JsonDict,
    interval_seconds: int | None,
    max_wait_seconds: int | None,
) -> tuple[int, int]:
    """Return ``(interval, max_wait)`` from explicit overrides or config defaults."""
    polling_cfg: JsonDict = acm_cfg.get("polling", {})
    interval = (
        interval_seconds
        if interval_seconds is not None
        else int(polling_cfg.get("interval_seconds", 10))
    )
    max_wait = (
        max_wait_seconds
        if max_wait_seconds is not None
        else int(polling_cfg.get("max_wait_seconds", 600))
    )
    return interval, max_wait


def _check_terminal_status(
    detail: ACMCertificateDetail,
    certificate_arn: str,
    elapsed: float,
) -> None:
    """Raise ``ACMValidationError`` if the certificate reached a non-issued terminal status."""
    status = detail.status
    if status in _TERMINAL_STATUSES and status != "ISSUED":
        reason = detail.failure_reason or "no failure reason provided"
        raise ACMValidationError(
            f"Certificate '{certificate_arn}' reached terminal status "
            f"'{status}' after {elapsed:.1f}s: {reason}."
        )


def wait_for_issuance(
    acm_cfg: JsonDict,
    certificate_arn: str,
    *,
    interval_seconds: int | None = None,
    max_wait_seconds: int | None = None,
) -> ACMCertificateDetail:
    """Poll until a certificate is issued or a terminal state is reached.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to wait on.
        interval_seconds: Override polling interval (seconds).
        max_wait_seconds: Override maximum wait time (seconds).

    Returns:
        The ``ACMCertificateDetail`` once the certificate reaches
        ``ISSUED`` status.

    Raises:
        ACMValidationError: If the certificate reaches a failure state or
            the timeout is exceeded.
    """
    interval, max_wait = _resolve_polling_params(acm_cfg, interval_seconds, max_wait_seconds)
    short_id = arn_short_id(certificate_arn)
    logger.info(
        "ACM: waiting for certificate to be issued.",
        extra={"short_id": short_id, "interval_seconds": interval, "timeout_seconds": max_wait},
    )

    deadline = time.monotonic() + max_wait
    last_status = "UNKNOWN"
    while True:
        elapsed = max_wait - (deadline - time.monotonic())
        detail = describe_certificate(acm_cfg, certificate_arn)
        last_status = detail.status

        if last_status == "ISSUED":
            logger.info(
                "ACM: certificate is now ISSUED.",
                extra={"short_id": short_id, "elapsed_seconds": round(elapsed, 1)},
            )
            return detail

        _check_terminal_status(detail, certificate_arn, elapsed)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

        logger.debug(
            "ACM: certificate polling.",
            extra={
                "short_id": short_id,
                "status": last_status,
                "interval_seconds": interval,
                "elapsed_seconds": round(elapsed, 1),
                "max_wait_seconds": max_wait,
            },
        )
        time.sleep(min(interval, remaining))

    raise ACMValidationError(
        f"Timed out after {max_wait}s waiting for certificate "
        f"'{certificate_arn}' to be issued.  Last status: {last_status}."
    )


# =============================================================================
# Private CA: issue_private_certificate
# =============================================================================


def _resolve_private_ca_params(
    acm_cfg: JsonDict,
    csr_pem: str,
    ca_arn: str | None,
    signing_algorithm: str | None,
    validity_days: int | None,
    template_arn: str | None,
    idempotency_token: str | None,
) -> tuple[JsonDict, str, str, int]:
    """Resolve effective values and build the API parameter dict for ``IssueCertificate``.

    Returns:
        A tuple of ``(params, effective_ca_arn, effective_signing, effective_validity)``.

    Raises:
        ACMPrivateCAError: If the CA ARN is not configured.
    """
    pca_cfg: JsonDict = acm_cfg.get("private_ca", {})
    effective_ca_arn = ca_arn or pca_cfg.get("ca_arn", "")
    effective_signing = signing_algorithm or pca_cfg.get("signing_algorithm", "SHA256WITHRSA")
    effective_validity = (
        validity_days if validity_days is not None else int(pca_cfg.get("validity_days", 365))
    )
    effective_template = template_arn or pca_cfg.get("template_arn", "")

    if not effective_ca_arn:
        raise ACMPrivateCAError(_PRIVATE_CA_ARN_REQUIRED_MSG)

    params: JsonDict = {
        "CertificateAuthorityArn": effective_ca_arn,
        "Csr": csr_pem.encode("utf-8") if isinstance(csr_pem, str) else csr_pem,
        "SigningAlgorithm": effective_signing,
        "Validity": {
            "Value": effective_validity,
            "Type": "DAYS",
        },
    }

    if effective_template:
        params["TemplateArn"] = effective_template

    if idempotency_token:
        params["IdempotencyToken"] = idempotency_token

    return params, effective_ca_arn, effective_signing, effective_validity


def issue_private_certificate(
    acm_cfg: JsonDict,
    csr_pem: str,
    *,
    ca_arn: str | None = None,
    signing_algorithm: str | None = None,
    validity_days: int | None = None,
    template_arn: str | None = None,
    idempotency_token: str | None = None,
) -> str:
    """Issue a certificate from an AWS Private CA.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        csr_pem: PEM-encoded Certificate Signing Request.
        ca_arn: ARN of the Private CA.  Defaults to config value.
        signing_algorithm: Signing algorithm (e.g. ``"SHA256WITHRSA"``).
        validity_days: Validity period in days.
        template_arn: Optional ACM-PCA template ARN for extended key
            usage or policy constraints.
        idempotency_token: Optional idempotency token.

    Returns:
        The ARN of the issued certificate.

    Raises:
        ACMPrivateCAError: If the issue call fails or the CA ARN is not
            configured.
    """
    params, effective_ca_arn, effective_signing, effective_validity = _resolve_private_ca_params(
        acm_cfg,
        csr_pem,
        ca_arn,
        signing_algorithm,
        validity_days,
        template_arn,
        idempotency_token,
    )

    pca_client = _build_acm_pca_client(acm_cfg)
    try:
        response = pca_client.issue_certificate(**params)
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        raise ACMPrivateCAError(
            f"ACM-PCA issue_certificate failed (ca='{effective_ca_arn}'): "
            f"[{code}] {_boto_error_message(exc)}"
        ) from exc

    cert_arn = response.get("CertificateArn")
    if not cert_arn:
        raise ACMPrivateCAError(
            f"ACM-PCA issue_certificate response missing 'CertificateArn' "
            f"for CA '{effective_ca_arn}'."
        )
    logger.info(
        "ACM-PCA: issued certificate.",
        extra={
            "arn": cert_arn,
            "ca_arn": effective_ca_arn,
            "algorithm": effective_signing,
            "validity_days": effective_validity,
        },
    )
    return cert_arn


# =============================================================================
# Private CA: get_private_certificate
# =============================================================================


def get_private_certificate(
    acm_cfg: JsonDict,
    certificate_arn: str,
    *,
    ca_arn: str | None = None,
) -> tuple[str, str]:
    """Retrieve a private CA-issued certificate and its chain.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to retrieve.
        ca_arn: ARN of the issuing Private CA.  Defaults to config value.

    Returns:
        A tuple of ``(certificate_pem, certificate_chain_pem)``.

    Raises:
        ACMPrivateCAError: If the get call fails or certificate is not
            yet available (``RequestInProgressException``).
    """
    pca_cfg: JsonDict = acm_cfg.get("private_ca", {})
    effective_ca_arn = ca_arn or pca_cfg.get("ca_arn", "")

    if not effective_ca_arn:
        raise ACMPrivateCAError(_PRIVATE_CA_ARN_REQUIRED_MSG)

    pca_client = _build_acm_pca_client(acm_cfg)
    try:
        response = pca_client.get_certificate(
            CertificateAuthorityArn=effective_ca_arn,
            CertificateArn=certificate_arn,
        )
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        if code == "RequestInProgressException":
            raise ACMPrivateCAError(
                f"Certificate '{certificate_arn}' issuance is still in progress.  "
                "Retry after a short delay."
            ) from exc
        raise ACMPrivateCAError(
            f"ACM-PCA get_certificate failed for '{certificate_arn}': "
            f"[{code}] {_boto_error_message(exc)}"
        ) from exc

    cert_pem: str = response.get("Certificate", "")
    chain_pem: str = response.get("CertificateChain", "")

    if not cert_pem:
        raise ACMPrivateCAError(
            f"ACM-PCA get_certificate returned empty certificate for '{certificate_arn}'."
        )

    logger.info(
        "ACM-PCA: retrieved certificate.",
        extra={"arn": certificate_arn, "ca_arn": effective_ca_arn},
    )
    return cert_pem, chain_pem


# =============================================================================
# Private CA: revoke_private_certificate
# =============================================================================


def revoke_private_certificate(
    acm_cfg: JsonDict,
    certificate_arn: str,
    certificate_serial: str,
    revocation_reason: str = "UNSPECIFIED",
    *,
    ca_arn: str | None = None,
) -> None:
    """Revoke a private CA certificate.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to revoke.
        certificate_serial: Serial number of the certificate (hex string).
        revocation_reason: One of ``UNSPECIFIED``, ``KEY_COMPROMISE``,
            ``CERTIFICATE_AUTHORITY_COMPROMISE``, ``AFFILIATION_CHANGED``,
            ``SUPERSEDED``, ``CESSATION_OF_OPERATION``,
            ``PRIVILEGE_WITHDRAWN``, ``A_A_COMPROMISE``.
        ca_arn: ARN of the issuing Private CA.  Defaults to config value.

    Raises:
        ACMPrivateCAError: If the revoke call fails.
    """
    pca_cfg: JsonDict = acm_cfg.get("private_ca", {})
    effective_ca_arn = ca_arn or pca_cfg.get("ca_arn", "")

    if not effective_ca_arn:
        raise ACMPrivateCAError(_PRIVATE_CA_ARN_REQUIRED_MSG)

    pca_client = _build_acm_pca_client(acm_cfg)
    try:
        pca_client.revoke_certificate(
            CertificateAuthorityArn=effective_ca_arn,
            CertificateSerial=certificate_serial,
            RevocationReason=revocation_reason,
        )
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        raise ACMPrivateCAError(
            f"ACM-PCA revoke_certificate failed for '{certificate_arn}' "
            f"(serial='{certificate_serial}'): [{code}] {_boto_error_message(exc)}"
        ) from exc

    logger.info(
        "ACM-PCA: revoked certificate.",
        extra={"arn": certificate_arn, "serial": certificate_serial, "reason": revocation_reason},
    )


# =============================================================================
# Private CA: list_private_certificates
# =============================================================================


def _matches_private_ca(item: JsonDict, effective_ca_arn: str, acm_client_obj: Any) -> bool:
    """Return ``True`` if *item* was issued by the private CA identified by *effective_ca_arn*.

    Checks the ``CertificateAuthorityArn`` field in the summary first; when
    absent (older API responses) it falls back to a ``describe_certificate``
    call.
    """
    if item.get("Type") != "PRIVATE":
        return False

    item_ca = item.get("CertificateAuthorityArn")
    if item_ca:
        return item_ca == effective_ca_arn

    # Fallback: describe_certificate for authoritative CA ARN check.
    try:
        detail = acm_client_obj.describe_certificate(
            CertificateArn=item["CertificateArn"],
        )
        cert_detail = detail.get("Certificate", {})
        return cert_detail.get("CertificateAuthorityArn") == effective_ca_arn
    except botocore.exceptions.ClientError:
        # If we cannot verify the CA, skip the certificate
        # rather than returning an unverified result.
        return False


def list_private_certificates(
    acm_cfg: JsonDict,
    *,
    ca_arn: str | None = None,
    max_items: int | None = None,
) -> list[JsonDict]:
    """List certificates issued by a private CA.

    Uses the ACM ``list_certificates`` API filtered by the Private CA ARN
    to return only certificates issued by the specified authority.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        ca_arn: ARN of the Private CA.  Defaults to config value.
        max_items: Optional cap on the number of results returned.

    Returns:
        List of certificate summary dicts as returned by the ACM API.

    Raises:
        ACMPrivateCAError: If the list call fails or the CA ARN is not
            configured.
    """
    pca_cfg: JsonDict = acm_cfg.get("private_ca", {})
    effective_ca_arn = ca_arn or pca_cfg.get("ca_arn", "")

    if not effective_ca_arn:
        raise ACMPrivateCAError(_PRIVATE_CA_ARN_REQUIRED_MSG)

    client = _build_acm_client(acm_cfg)
    params: JsonDict = {
        "Includes": {
            "keyTypes": list(_VALID_KEY_ALGORITHMS),
        },
    }

    results: list[JsonDict] = []
    try:
        paginator = client.get_paginator("list_certificates")
        page_iterator = paginator.paginate(**params)
        for page in page_iterator:
            for item in page.get("CertificateSummaryList", []):
                if not _matches_private_ca(item, effective_ca_arn, client):
                    continue
                results.append(item)
                if max_items is not None and len(results) >= max_items:
                    return results
    except botocore.exceptions.ClientError as exc:
        code = _boto_error_code(exc)
        raise ACMPrivateCAError(
            f"ACM list_certificates (private CA filter) failed: "
            f"[{code}] {_boto_error_message(exc)}"
        ) from exc

    logger.info(
        "ACM-PCA: listed private certificates.",
        extra={"count": len(results), "ca_arn": effective_ca_arn},
    )
    return results


# =============================================================================
# Convenience: export + persist
# =============================================================================


def export_and_persist(
    acm_cfg: JsonDict,
    certificate_arn: str,
    passphrase: bytes,
    *,
    vault_client: Any = None,
) -> dict[str, str]:
    """Export a certificate from ACM and persist the bundle.

    Combines ``export_certificate`` and ``certificate_utils.persist_bundle``
    to provide a single-call workflow.

    Args:
        acm_cfg: The ``acm`` section of the application config.
        certificate_arn: ARN of the certificate to export.
        passphrase: Passphrase for the ACM export (bytes).
        vault_client: Optional authenticated hvac.Client for Vault output.

    Returns:
        Dict mapping output labels to filesystem paths or Vault paths.

    Raises:
        ACMExportError: If export fails.
        CertificateExportError: If persisting fails.
    """
    bundle = export_certificate(acm_cfg, certificate_arn, passphrase)
    output_cfg: JsonDict = acm_cfg.get("output", {})

    written = cu.persist_bundle(bundle, output_cfg, vault_client=vault_client)
    logger.info(
        "ACM: exported and persisted certificate.",
        extra={"arn": certificate_arn, "written": written},
    )
    return written

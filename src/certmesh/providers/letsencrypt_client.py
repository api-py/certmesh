"""
certmesh.providers.letsencrypt_client
======================================

Let's Encrypt / ACME v2 (RFC 8555) certificate provider supporting
certificate request, revocation, and local certificate listing.

Supported operations
--------------------
* ``request_certificate``  -- Request a new DV certificate via ACME.
* ``revoke_certificate``   -- Revoke a previously issued certificate.
* ``list_certificates``    -- List locally-persisted certificates (file scan).
  ACME (RFC 8555) defines no server-side list API, so this function scans
  the configured output directory for PEM files previously issued by certmesh.

Challenge types
~~~~~~~~~~~~~~~
* **DNS-01** -- Provision a ``_acme-challenge.<domain>`` TXT record.
  Required for wildcard certificates.
* **HTTP-01** -- Serve a token at ``http://<domain>/.well-known/acme-challenge/<token>``.
  Simplest for single-domain certificates on publicly reachable hosts.
* **TLS-ALPN-01** -- Respond on port 443 with a self-signed cert carrying the
  ``acmeIdentifier`` extension.  Not currently implemented in this module.

Rate limits (Let's Encrypt production)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
* 50 certificates per registered domain per week.
* 300 new orders per account per 3 hours.
* 5 duplicate certificates per week.
* 5 failed validations per hostname per hour.
* Overall request limit: 20 requests per second.
Use the **staging** environment (``LETSENCRYPT_STAGING``) during development
to avoid hitting production rate limits.

Certificate validity
~~~~~~~~~~~~~~~~~~~~
Let's Encrypt certificates are valid for **90 days**.  Recommended renewal
window is at **60 days** (30 days before expiry) to allow time for
retry on transient failures.

Account key management
~~~~~~~~~~~~~~~~~~~~~~
An RSA account key is required for ACME registration.  If ``account_key_path``
is configured, the key is loaded from disk on subsequent runs or generated
and persisted on first use.  If no path is given a transient key is created.

Dependencies
~~~~~~~~~~~~
``acme>=2.0.0``, ``josepy>=1.13.0``, ``cryptography``

Configuration keys
~~~~~~~~~~~~~~~~~~
``directory_url``   -- ACME directory URL (default: staging).
``email``           -- Contact e-mail registered with the CA.
``agree_tos``       -- Agree to the CA Terms of Service (required for registration).
``challenge_handler`` -- Callable or plugin name for DNS-01/HTTP-01 provisioning.
``account_key_path``  -- Path to persist the ACME account key (PEM).
``output.base_path``  -- Directory where issued certificates are written.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import josepy as jose
import requests as _requests
from acme import challenges, client, messages
from acme import errors as acme_errors
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from certmesh.exceptions import (
    LetsEncryptChallengeError,
    LetsEncryptError,
    LetsEncryptOrderError,
    LetsEncryptRateLimitError,
    LetsEncryptRegistrationError,
)

logger = logging.getLogger(__name__)

# ACME directory URLs
LETSENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING = "https://acme-le-staging-v02.api.letsencrypt.org/directory"

_ACCOUNT_KEY_BITS = 2048


# ---------------------------------------------------------------------------
# Account key helpers
# ---------------------------------------------------------------------------


def generate_account_key() -> jose.JWKRSA:
    """Generate a new RSA key pair for ACME account registration."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=_ACCOUNT_KEY_BITS)
    return jose.JWKRSA(key=private_key)


def load_account_key(pem_data: bytes) -> jose.JWKRSA:
    """Load an existing ACME account key from PEM bytes."""
    private_key = serialization.load_pem_private_key(pem_data, password=None)
    return jose.JWKRSA(key=private_key)


def serialize_account_key(account_key: jose.JWKRSA) -> bytes:
    """Serialize an ACME account key to PEM bytes."""
    return account_key.key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_or_generate_account_key(key_path: str | None = None) -> jose.JWKRSA:
    """Load an existing ACME account key from *key_path*, or generate and persist a new one.

    If *key_path* is ``None`` a fresh key is returned without persistence
    (backward-compatible behaviour).
    """
    import os

    if key_path and os.path.isfile(key_path):
        logger.info("Loading existing ACME account key.", extra={"path": key_path})
        with open(key_path, "rb") as fh:
            return load_account_key(fh.read())

    key = generate_account_key()

    if key_path:
        os.makedirs(os.path.dirname(key_path) or ".", exist_ok=True)
        with open(os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            fh.write(serialize_account_key(key))
        logger.info("Generated and saved new ACME account key.", extra={"path": key_path})
    else:
        logger.info("Generated new ACME account key (not persisted).")

    return key


# ---------------------------------------------------------------------------
# ACME client creation
# ---------------------------------------------------------------------------


def create_acme_client(
    directory_url: str = LETSENCRYPT_STAGING,
    account_key: jose.JWKRSA | None = None,
    email: str | None = None,
    agree_tos: bool = False,
    account_key_path: str | None = None,
) -> client.ClientV2:
    """Create and register an ACME v2 client.

    Parameters
    ----------
    directory_url:
        ACME directory URL.  Defaults to Let's Encrypt **staging**.
    account_key:
        Existing account key.  A new one is generated if ``None``.
    email:
        Contact e-mail for the ACME account.
    agree_tos:
        Whether to agree to the CA's Terms of Service.
    account_key_path:
        Path to persist/load the ACME account key (PEM file).
        When set, the key is loaded from this path if it exists,
        or generated and saved to it on first use.

    Returns
    -------
    client.ClientV2
    """
    if account_key is None:
        account_key = load_or_generate_account_key(account_key_path)

    try:
        net = client.ClientNetwork(account_key, user_agent="certmesh")
        directory = messages.Directory.from_json(net.get(directory_url).json())
        acme_client = client.ClientV2(directory, net=net)
    except (acme_errors.Error, _requests.RequestException, ValueError) as exc:
        raise LetsEncryptError(
            f"Failed to connect to ACME directory at {directory_url}: {exc}"
        ) from exc

    registration = messages.NewRegistration.from_data(
        email=email,
        terms_of_service_agreed=agree_tos,
    )
    try:
        acme_client.new_account(registration)
        logger.info("ACME account registered.", extra={"email": email or "<none>"})
    except acme_errors.ConflictError:
        # Account already registered — this is the normal path on subsequent runs.
        logger.info("Using existing ACME account.", extra={})
    except (acme_errors.Error, _requests.RequestException) as exc:
        error_str = str(exc).lower()
        if "already" in error_str or "existing" in error_str:
            logger.info("Using existing ACME account.", extra={})
        else:
            raise LetsEncryptRegistrationError(f"ACME account registration failed: {exc}") from exc

    return acme_client


# ---------------------------------------------------------------------------
# Certificate request
# ---------------------------------------------------------------------------


def _select_challenge(
    authz_body: messages.Authorization,
    challenge_type: str,
) -> messages.ChallengeBody:
    """Select the requested challenge type from an authorization."""
    for chall_body in authz_body.challenges:
        if challenge_type == "dns-01" and isinstance(chall_body.chall, challenges.DNS01):
            return chall_body
        if challenge_type == "http-01" and isinstance(chall_body.chall, challenges.HTTP01):
            return chall_body
    available = [type(c.chall).__name__ for c in authz_body.challenges]
    raise LetsEncryptChallengeError(
        f"Challenge type '{challenge_type}' not offered for "
        f"{authz_body.identifier.value}.  Available: {available}"
    )


def _process_authorization(
    acme_client: client.ClientV2,
    authz: Any,
    challenge_type: str,
    challenge_handler: Any | None,
) -> None:
    """Process a single ACME authorization: select challenge, invoke handler, answer."""
    domain = authz.body.identifier.value
    logger.debug("Processing authorization for domain.", extra={"domain": domain})

    chall_body = _select_challenge(authz.body, challenge_type)
    validation = chall_body.chall.validation(acme_client.net.key)
    token = chall_body.chall.encode("token")

    if challenge_handler is not None:
        try:
            challenge_handler(domain, token, validation)
        except LetsEncryptChallengeError:
            raise
        except Exception as exc:
            raise LetsEncryptChallengeError(
                f"Challenge handler failed for {domain}: {exc}"
            ) from exc
    else:
        logger.warning(
            "No challenge handler provided.",
            extra={"domain": domain, "token": token, "validation": validation},
        )

    try:
        acme_client.answer_challenge(
            chall_body,
            chall_body.response(acme_client.net.key),
        )
    except (acme_errors.Error, _requests.RequestException) as exc:
        raise LetsEncryptChallengeError(
            f"Failed to answer {challenge_type} challenge for {domain}: {exc}"
        ) from exc


def request_certificate(
    acme_client: client.ClientV2,
    common_name: str,
    san: list[str] | None = None,
    challenge_type: str = "dns-01",
    challenge_handler: Any | None = None,
    timeout: int = 300,
) -> dict[str, str]:
    """Request a certificate via ACME.

    Parameters
    ----------
    acme_client:
        Authenticated ACME v2 client.
    common_name:
        Primary domain name.
    san:
        Additional Subject Alternative Names.
    challenge_type:
        ``"dns-01"`` or ``"http-01"``.
    challenge_handler:
        Callable ``(domain, token, validation) -> None`` that provisions
        the challenge response and blocks until it is live.
    timeout:
        Max seconds for order finalization.

    Returns
    -------
    dict
        Keys: ``certificate``, ``chain``, ``fullchain``, ``private_key``
        (all PEM-encoded strings).
    """
    domains = [common_name] + (san or [])
    logger.info(
        "Requesting ACME certificate.",
        extra={"common_name": common_name, "sans": san or [], "challenge_type": challenge_type},
    )

    # Generate certificate private key (4096-bit, consistent with other providers)
    cert_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

    # Build CSR
    csr_builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    )
    all_dns_names = [x509.DNSName(d) for d in domains]
    csr_builder = csr_builder.add_extension(
        x509.SubjectAlternativeName(all_dns_names),
        critical=False,
    )
    csr = csr_builder.sign(cert_key, hashes.SHA256())
    csr_pem = csr.public_bytes(serialization.Encoding.PEM)

    # Place order
    try:
        order = acme_client.new_order(csr_pem)
    except (acme_errors.Error, _requests.RequestException) as exc:
        _check_rate_limit(exc, common_name, "order creation")
        raise LetsEncryptOrderError(
            f"Failed to create ACME order for {common_name}: {exc}"
        ) from exc

    # Process authorizations
    for authz in order.authorizations:
        _process_authorization(acme_client, authz, challenge_type, challenge_handler)

    # Finalize
    deadline = time.monotonic() + timeout
    try:
        order = acme_client.poll_and_finalize(order, deadline=deadline)
    except (acme_errors.Error, _requests.RequestException) as exc:
        _check_rate_limit(exc, common_name, "finalization")
        raise LetsEncryptOrderError(f"Order finalization failed for {common_name}: {exc}") from exc

    fullchain_pem = order.fullchain_pem
    cert_pem, chain_pem = _split_fullchain(fullchain_pem)

    private_key_pem = cert_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()

    logger.info("ACME certificate issued.", extra={"common_name": common_name})
    return {
        "certificate": cert_pem,
        "chain": chain_pem,
        "fullchain": fullchain_pem,
        "private_key": private_key_pem,
    }


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------


def revoke_certificate(
    acme_client: client.ClientV2,
    cert_pem: str,
    reason: int = 0,
) -> None:
    """Revoke a previously issued ACME certificate.

    Parameters
    ----------
    acme_client:
        Authenticated ACME client.
    cert_pem:
        PEM-encoded certificate to revoke.
    reason:
        RFC 5280 revocation reason code (0 = unspecified).
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        wrapped = jose.ComparableX509(cert)
        acme_client.revoke(wrapped, reason)
        logger.info("ACME certificate revoked.", extra={"reason": reason})
    except (acme_errors.Error, _requests.RequestException, ValueError) as exc:
        raise LetsEncryptError(f"Certificate revocation failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _split_fullchain(fullchain_pem: str) -> tuple[str, str]:
    """Split a fullchain PEM into (leaf cert, intermediates)."""
    marker = "-----END CERTIFICATE-----"
    parts = fullchain_pem.split(marker)
    if len(parts) < 2:
        return fullchain_pem, ""
    cert = parts[0] + marker + "\n"
    chain = marker.join(parts[1:]).strip()
    if chain:
        chain += "\n"
    return cert, chain


def _check_rate_limit(exc: Exception, cn: str, context: str) -> None:
    """Raise ``LetsEncryptRateLimitError`` if the error looks like a rate limit."""
    msg = str(exc).lower()
    if "rate" in msg or "limit" in msg or "too many" in msg:
        raise LetsEncryptRateLimitError(
            f"ACME rate limit during {context} for {cn}: {exc}"
        ) from exc


# ---------------------------------------------------------------------------
# Certificate listing (local file scan)
# ---------------------------------------------------------------------------


def list_certificates(le_cfg: dict[str, Any]) -> list:
    """List locally-persisted Let's Encrypt certificates.

    Since ACME (RFC 8555) has no server-side list API, this function scans
    the configured output directory for certificate PEM files previously
    issued by certmesh.
    """
    from pathlib import Path

    output_cfg = le_cfg.get("output", {})
    base_path = output_cfg.get("base_path", "")
    if not base_path:
        logger.debug("Let's Encrypt output base_path not configured.")
        return []

    cert_dir = Path(base_path)
    if not cert_dir.is_dir():
        return []

    results: list[dict[str, str]] = []
    for cert_path in sorted(cert_dir.glob("*_cert.pem")):
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            cn = cn_attrs[0].value if cn_attrs else cert_path.stem
            results.append(
                {
                    "common_name": cn,
                    "serial_number": format(cert.serial_number, "x"),
                    "not_after": cert.not_valid_after_utc.isoformat(),
                    "not_before": cert.not_valid_before_utc.isoformat(),
                    "path": str(cert_path),
                    "provider": "letsencrypt",
                }
            )
        except (OSError, ValueError) as exc:
            logger.warning(
                "Could not read LE cert",
                extra={"path": str(cert_path), "error": str(exc)},
            )

    return results

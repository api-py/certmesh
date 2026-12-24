"""
certmesh.certificate_utils
============================

Pure-function utilities for cryptographic operations and certificate
material persistence.  No network calls; no Vault interaction.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import hvac
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPrivateKeyTypes
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certmesh import JsonDict
from certmesh.exceptions import (
    CertificateExportError,
    CertificateValidationError,
    ConfigurationError,
    CSRGenerationError,
    KeyGenerationError,
    PKCS12ParseError,
    SecretsManagerWriteError,
)

logger = logging.getLogger(__name__)


# =============================================================================
# Data models
# =============================================================================


@dataclass(slots=True, frozen=True)
class SubjectInfo:
    """X.509 distinguished name components for a certificate subject."""

    common_name: str
    organisation: str = ""
    organisational_unit: str = ""
    country: str = "US"
    state: str = ""
    locality: str = ""
    san_dns_names: list[str] = field(default_factory=list)
    san_ip_addresses: list[str] = field(default_factory=list)
    san_uris: list[str] = field(default_factory=list)


@dataclass(slots=True, frozen=True)
class CertificateBundle:
    """All material produced by a successful certificate issuance."""

    certificate_pem: str
    private_key_pem: str
    chain_pem: str | None
    certificate_pem_b64: str
    serial_number: str
    common_name: str
    not_after: datetime
    source_id: str


# =============================================================================
# Key generation
# =============================================================================


def generate_rsa_private_key(key_size: int = 4096) -> rsa.RSAPrivateKey:
    """Generate an RSA private key."""
    if key_size not in (2048, 3072, 4096):
        raise KeyGenerationError(
            f"Unsupported key_size {key_size}. Permitted values: 2048, 3072, 4096."
        )
    try:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )
    except (ValueError, TypeError, OSError) as exc:
        raise KeyGenerationError(
            f"RSA key generation failed (key_size={key_size}): {exc}"
        ) from exc

    logger.debug("Generated RSA private key", extra={"key_size": key_size})
    return private_key


_EC_CURVES: dict[str, ec.EllipticCurve] = {
    "P-256": ec.SECP256R1(),
    "P-384": ec.SECP384R1(),
    "P-521": ec.SECP521R1(),
}


def generate_ec_private_key(curve: str = "P-256") -> ec.EllipticCurvePrivateKey:
    """Generate an EC private key for the given named curve.

    Args:
        curve: Named curve — one of ``"P-256"``, ``"P-384"``, ``"P-521"``.

    Returns:
        An EC private key instance.

    Raises:
        KeyGenerationError: If the curve name is unsupported or key generation fails.
    """
    if curve not in _EC_CURVES:
        raise KeyGenerationError(
            f"Unsupported curve '{curve}'. Permitted values: {sorted(_EC_CURVES)}"
        )
    try:
        private_key = ec.generate_private_key(_EC_CURVES[curve])
    except (ValueError, TypeError, OSError) as exc:
        raise KeyGenerationError(f"EC key generation failed (curve={curve}): {exc}") from exc

    logger.debug("Generated EC private key", extra={"curve": curve})
    return private_key


def private_key_to_pem(private_key: CertificateIssuerPrivateKeyTypes) -> bytes:
    """Serialise a private key to unencrypted PKCS#8 PEM bytes."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


# =============================================================================
# CSR generation
# =============================================================================


def _build_san_names(subject: SubjectInfo) -> list[x509.GeneralName]:
    """Build the list of Subject Alternative Name entries from *subject*.

    DNS names, IP addresses, and URIs are collected from the corresponding
    ``SubjectInfo`` fields.  When no explicit SAN entries exist the common
    name is added as a DNS SAN so the resulting certificate is still usable
    by TLS clients that only inspect the SAN extension.
    """
    san_entries: list[x509.GeneralName] = [x509.DNSName(name) for name in subject.san_dns_names]
    for ip_str in subject.san_ip_addresses:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
    for uri in subject.san_uris:
        san_entries.append(x509.UniformResourceIdentifier(uri))
    if not san_entries:
        san_entries = [x509.DNSName(subject.common_name)]
    return san_entries


def build_csr(
    private_key: CertificateIssuerPrivateKeyTypes,
    subject: SubjectInfo,
) -> x509.CertificateSigningRequest:
    """Build and sign a Certificate Signing Request.

    Supports DNS SANs, IP address SANs, and URI SANs via ``SubjectInfo``.
    If no SAN entries are provided the CN is added as a DNS SAN automatically.
    """
    try:
        name_attrs: list[x509.NameAttribute] = []
        if subject.country:
            name_attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, subject.country))
        if subject.state:
            name_attrs.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, subject.state))
        if subject.locality:
            name_attrs.append(x509.NameAttribute(NameOID.LOCALITY_NAME, subject.locality))
        if subject.organisation:
            name_attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject.organisation))
        if subject.organisational_unit:
            name_attrs.append(
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, subject.organisational_unit)
            )
        name_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, subject.common_name))

        builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(name_attrs))

        san_entries = _build_san_names(subject)

        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_entries),
            critical=False,
        )

        csr = builder.sign(private_key, hashes.SHA256())
    except CSRGenerationError:
        raise
    except (ValueError, TypeError) as exc:
        raise CSRGenerationError(
            f"Failed to build CSR for '{subject.common_name}': {exc}"
        ) from exc

    logger.debug(
        "Built CSR",
        extra={"common_name": subject.common_name, "san_count": len(san_entries)},
    )
    return csr


def csr_to_pem(csr: x509.CertificateSigningRequest) -> str:
    """Return the CSR as a PEM-encoded string (UTF-8)."""
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


# =============================================================================
# PKCS#12 parsing
# =============================================================================


def parse_pkcs12_bundle(
    pkcs12_bytes: bytes,
    passphrase: str | None,
) -> tuple[bytes, bytes, bytes | None]:
    """Extract certificate, private key, and optional chain from a PKCS#12 bundle."""
    password_bytes: bytes | None = passphrase.encode("utf-8") if passphrase else None

    try:
        loaded = pkcs12.load_pkcs12(pkcs12_bytes, password_bytes)
    except (ValueError, TypeError) as exc:
        raise PKCS12ParseError(
            f"Failed to parse PKCS#12 bundle: {exc}. "
            "Verify the passphrase and that the bundle is valid PKCS#12 data."
        ) from exc

    if loaded.key is None:
        raise PKCS12ParseError("PKCS#12 bundle does not contain a private key.")

    private_key_pem: bytes = loaded.key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    if loaded.cert is None:
        raise PKCS12ParseError("PKCS#12 bundle does not contain a certificate.")
    cert_pem: bytes = loaded.cert.certificate.public_bytes(serialization.Encoding.PEM)

    chain_pem: bytes | None = None
    if loaded.additional_certs:
        chain_pem = b"".join(
            ac.certificate.public_bytes(serialization.Encoding.PEM)
            for ac in loaded.additional_certs
        )

    logger.debug("Parsed PKCS#12 bundle successfully.")
    return cert_pem, private_key_pem, chain_pem


def _parse_chain_pem(chain_pem: bytes) -> list[x509.Certificate] | None:
    """Parse concatenated PEM chain bytes into a list of certificates.

    Returns ``None`` when *chain_pem* contains no valid certificates.
    Unparseable chunks are silently skipped.
    """
    marker = b"-----END CERTIFICATE-----"
    parts = chain_pem.split(marker)
    chain_certs: list[x509.Certificate] = []
    for part in parts:
        chunk = part.strip()
        if not chunk:
            continue
        pem_block = chunk + b"\n" + marker + b"\n"
        try:
            chain_certs.append(x509.load_pem_x509_certificate(pem_block))
        except (ValueError, TypeError) as exc:
            logger.debug("Skipping unparseable chain certificate chunk: %s", exc)
    return chain_certs or None


def create_pkcs12_bundle(
    cert_pem: bytes,
    private_key_pem: bytes,
    chain_pem: bytes | None = None,
    passphrase: str | None = None,
    friendly_name: str | None = None,
) -> bytes:
    """Create a PKCS#12 bundle from PEM-encoded certificate material.

    Args:
        cert_pem: PEM-encoded leaf certificate.
        private_key_pem: PEM-encoded private key (RSA or EC, PKCS#1 or PKCS#8).
        chain_pem: Optional PEM-encoded CA chain (concatenated PEM certificates).
        passphrase: Passphrase for encryption. ``None`` produces an unencrypted bundle.
        friendly_name: Optional alias stored in the PKCS#12 bag attributes.

    Returns:
        Raw PKCS#12 bytes.

    Raises:
        PKCS12ParseError: If the certificate or private key PEM cannot be parsed.
    """
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except (ValueError, TypeError) as exc:
        raise PKCS12ParseError(f"Failed to parse certificate PEM: {exc}") from exc

    try:
        key = load_pem_private_key(private_key_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise PKCS12ParseError(f"Failed to parse private key PEM: {exc}") from exc

    cas = _parse_chain_pem(chain_pem) if chain_pem else None

    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
        if passphrase is not None
        else serialization.NoEncryption()
    )

    name_bytes = friendly_name.encode("utf-8") if friendly_name else None

    try:
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=name_bytes,
            key=key,
            cert=cert,
            cas=cas,
            encryption_algorithm=encryption,
        )
    except (ValueError, TypeError) as exc:
        raise PKCS12ParseError(f"Failed to create PKCS#12 bundle: {exc}") from exc

    logger.debug(
        "Created PKCS#12 bundle",
        extra={"encrypted": passphrase is not None, "chain_certs": len(cas) if cas else 0},
    )
    return p12_bytes


# =============================================================================
# Bundle assembly
# =============================================================================


def assemble_bundle(
    *,
    cert_pem: bytes,
    private_key_pem: bytes,
    chain_pem: bytes | None,
    source_id: str,
    strict: bool = False,
) -> CertificateBundle:
    """Parse a PEM certificate and assemble a ``CertificateBundle``.

    When *strict* is ``True``, validation failures (key mismatch, expired
    certificate, broken chain) raise ``CertificateValidationError``.
    In the default non-strict mode, issues are logged as warnings.
    """
    try:
        parsed_cert = x509.load_pem_x509_certificate(cert_pem)
    except (ValueError, TypeError) as exc:
        raise CertificateExportError(
            f"Failed to parse PEM certificate for source '{source_id}': {exc}"
        ) from exc

    # Validate bundle integrity
    try:
        issues = validate_bundle(cert_pem, private_key_pem, chain_pem)
    except CertificateValidationError as exc:
        if strict:
            raise
        logger.warning(
            "Bundle validation could not complete",
            extra={"source_id": source_id, "error": str(exc)},
        )
        issues = []

    if issues:
        for issue in issues:
            logger.warning(
                "Bundle validation warning",
                extra={"source_id": source_id, "issue": issue},
            )
        if strict:
            raise CertificateValidationError(
                f"Certificate bundle validation failed for '{source_id}': " + "; ".join(issues)
            )

    cn_attrs = parsed_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = cn_attrs[0].value if cn_attrs else "unknown"

    cert_pem_str = cert_pem.decode("utf-8")
    return CertificateBundle(
        certificate_pem=cert_pem_str,
        private_key_pem=private_key_pem.decode("utf-8"),
        chain_pem=chain_pem.decode("utf-8") if chain_pem else None,
        certificate_pem_b64=base64.b64encode(cert_pem).decode("utf-8"),
        serial_number=format(parsed_cert.serial_number, "x"),
        common_name=common_name,
        not_after=parsed_cert.not_valid_after_utc,
        source_id=source_id,
    )


# =============================================================================
# Certificate validation
# =============================================================================


def verify_key_matches_certificate(private_key_pem: bytes, cert_pem: bytes) -> bool:
    """Check that *private_key_pem* is the key pair for the certificate in *cert_pem*.

    Compares the public-key fingerprints derived from both objects.

    Returns:
        ``True`` if the key matches, ``False`` otherwise.

    Raises:
        CertificateValidationError: If either PEM blob cannot be parsed.
    """
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except (ValueError, TypeError) as exc:
        raise CertificateValidationError(f"Cannot parse certificate PEM: {exc}") from exc

    try:
        key = load_pem_private_key(private_key_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise CertificateValidationError(f"Cannot parse private key PEM: {exc}") from exc

    cert_pub_bytes = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub_bytes = key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return cert_pub_bytes == key_pub_bytes


def verify_certificate_chain(cert_pem: bytes, chain_pem: bytes | None) -> bool:
    """Verify that the certificate chain forms a valid issuer hierarchy.

    Checks that the leaf certificate's issuer matches the first chain
    certificate's subject, and so on up the chain.  For self-signed
    certificates (or when *chain_pem* is ``None``) validation passes
    trivially.

    Returns:
        ``True`` if the chain is valid, ``False`` otherwise.

    Raises:
        CertificateValidationError: If any PEM blob cannot be parsed.
    """
    try:
        leaf = x509.load_pem_x509_certificate(cert_pem)
    except (ValueError, TypeError) as exc:
        raise CertificateValidationError(f"Cannot parse leaf certificate PEM: {exc}") from exc

    if not chain_pem:
        return True

    # Parse chain certificates
    marker = b"-----END CERTIFICATE-----"
    parts = chain_pem.split(marker)
    chain_certs: list[x509.Certificate] = []
    for part in parts:
        chunk = part.strip()
        if chunk:
            pem_block = chunk + b"\n" + marker + b"\n"
            try:
                chain_certs.append(x509.load_pem_x509_certificate(pem_block))
            except (ValueError, TypeError) as exc:
                raise CertificateValidationError(
                    f"Cannot parse chain certificate PEM: {exc}"
                ) from exc

    if not chain_certs:
        return True

    # Walk the chain: leaf -> intermediate(s) -> root
    current = leaf
    for ca_cert in chain_certs:
        if current.issuer != ca_cert.subject:
            logger.warning(
                "Certificate chain issuer mismatch",
                extra={
                    "cert_subject": current.subject.rfc4514_string(),
                    "cert_issuer": current.issuer.rfc4514_string(),
                    "ca_subject": ca_cert.subject.rfc4514_string(),
                },
            )
            return False
        current = ca_cert

    return True


def verify_certificate_not_expired(cert_pem: bytes) -> bool:
    """Check that the certificate is currently within its validity period.

    Returns:
        ``True`` if ``not_valid_before <= now <= not_valid_after``.

    Raises:
        CertificateValidationError: If the PEM cannot be parsed.
    """
    from datetime import datetime, timezone

    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
    except (ValueError, TypeError) as exc:
        raise CertificateValidationError(f"Cannot parse certificate PEM: {exc}") from exc

    now = datetime.now(timezone.utc)
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def validate_bundle(
    cert_pem: bytes,
    private_key_pem: bytes,
    chain_pem: bytes | None = None,
) -> list[str]:
    """Run all validation checks on a certificate bundle.

    Returns a list of human-readable warning strings.  An empty list
    means all checks passed.
    """
    warnings: list[str] = []

    if not verify_key_matches_certificate(private_key_pem, cert_pem):
        warnings.append("Private key does not match the certificate public key.")

    if not verify_certificate_not_expired(cert_pem):
        warnings.append("Certificate is outside its validity period (expired or not yet valid).")

    if chain_pem and not verify_certificate_chain(cert_pem, chain_pem):
        warnings.append("Certificate chain issuer/subject mismatch detected.")

    return warnings


# =============================================================================
# Output persistence
# =============================================================================


def _safe_open_write(
    path: Path,
    content: str | bytes,
    mode: int,
) -> None:
    """Write *content* to *path* using ``os.open`` for explicit permission control.

    Ensures the file descriptor is closed even if ``os.fdopen`` raises before
    the ``with`` block takes ownership.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, mode)
    try:
        binary = isinstance(content, bytes)
        with os.fdopen(fd, "wb" if binary else "w", encoding=None if binary else "utf-8") as fh:
            fh.write(content)
    except BaseException:
        # os.fdopen may have failed before entering the with-block, leaving
        # the raw fd open.  Attempt to close it; ignore OSError if fdopen
        # already closed it.
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


def persist_bundle(
    bundle: CertificateBundle,
    output_cfg: JsonDict,
    vault_client: hvac.Client | None = None,
) -> dict[str, str]:
    """Write certificate and private key material to configured destination(s).

    Supports single string destinations (``"filesystem"``, ``"vault"``,
    ``"secrets_manager"``) and the list format
    (``["filesystem", "vault", "secrets_manager"]``).
    """
    from certmesh.settings import validate_destinations

    raw_dest = output_cfg.get("destination", "filesystem")
    destinations = validate_destinations(raw_dest)
    written: dict[str, str] = {}

    if "filesystem" in destinations:
        paths = _write_to_filesystem(bundle, output_cfg)
        written.update(paths)

    if "vault" in destinations:
        vault_path = _write_to_vault(bundle, output_cfg, vault_client)
        written["vault"] = vault_path

    if "secrets_manager" in destinations:
        secret_name = _write_to_secrets_manager(bundle, output_cfg)
        written["secrets_manager"] = secret_name

    return written


def _write_to_filesystem(
    bundle: CertificateBundle,
    output_cfg: JsonDict,
) -> dict[str, str]:
    """Write PEM files to the filesystem base_path."""
    sid = bundle.source_id
    base = Path(output_cfg["base_path"])
    written_files: list[Path] = []

    try:
        base.mkdir(parents=True, exist_ok=True)

        cert_path = base / output_cfg["cert_filename"].format(
            order_id=sid, guid=sid, cert_arn_short=sid
        )
        key_path = base / output_cfg["key_filename"].format(
            order_id=sid, guid=sid, cert_arn_short=sid
        )

        _safe_open_write(cert_path, bundle.certificate_pem, 0o644)
        written_files.append(cert_path)
        logger.info("Wrote certificate PEM", extra={"path": str(cert_path), "mode": "0644"})

        _safe_open_write(key_path, bundle.private_key_pem, 0o600)
        written_files.append(key_path)
        logger.info("Wrote private key PEM", extra={"path": str(key_path), "mode": "0600"})

        result = {
            "filesystem_cert": str(cert_path),
            "filesystem_key": str(key_path),
        }

        if bundle.chain_pem and "chain_filename" in output_cfg:
            chain_path = base / output_cfg["chain_filename"].format(
                order_id=sid, guid=sid, cert_arn_short=sid
            )
            # CA chain certificates are public material — use 0644 like the cert.
            _safe_open_write(chain_path, bundle.chain_pem, 0o644)
            written_files.append(chain_path)
            logger.info("Wrote CA chain PEM", extra={"path": str(chain_path)})
            result["filesystem_chain"] = str(chain_path)

        if "pkcs12_filename" in output_cfg:
            p12_passphrase: str | None = output_cfg.get("pkcs12_passphrase") or None
            p12_path = base / output_cfg["pkcs12_filename"].format(
                order_id=sid, guid=sid, cert_arn_short=sid
            )
            chain_bytes = bundle.chain_pem.encode("utf-8") if bundle.chain_pem else None
            p12_bytes = create_pkcs12_bundle(
                cert_pem=bundle.certificate_pem.encode("utf-8"),
                private_key_pem=bundle.private_key_pem.encode("utf-8"),
                chain_pem=chain_bytes,
                passphrase=p12_passphrase,
                friendly_name=bundle.common_name,
            )
            _safe_open_write(p12_path, p12_bytes, 0o600)
            written_files.append(p12_path)
            logger.info("Wrote PKCS#12 bundle", extra={"path": str(p12_path), "mode": "0600"})
            result["filesystem_pkcs12"] = str(p12_path)

        return result

    except OSError as exc:
        # Clean up any partially-written files to avoid leaving stale
        # artefacts on disk (e.g. cert written but key write failed).
        for partial in written_files:
            try:
                partial.unlink(missing_ok=True)
                logger.warning(
                    "Cleaned up partial file after write failure", extra={"path": str(partial)}
                )
            except OSError:
                pass  # best-effort cleanup
        raise CertificateExportError(
            f"Failed to write certificate material to filesystem path '{base}': {exc}"
        ) from exc


def _write_to_vault(
    bundle: CertificateBundle,
    output_cfg: JsonDict,
    vault_cl: hvac.Client | None,
) -> str:
    """Write PEM material to a Vault KV path (v1 or v2 based on config)."""
    from certmesh.backends import vault_client as vc

    if vault_cl is None:
        raise ConfigurationError(
            "vault_client must be provided when output destination includes 'vault'."
        )

    vault_path: str = output_cfg["vault_path_template"].format(
        order_id=bundle.source_id,
        guid=bundle.source_id,
        cert_arn_short=bundle.source_id,
    )

    secret_data: dict[str, str] = {
        "certificate_pem": bundle.certificate_pem,
        "private_key_pem": bundle.private_key_pem,
        "certificate_pem_b64": bundle.certificate_pem_b64,
        "serial_number": bundle.serial_number,
        "common_name": bundle.common_name,
        "not_after": bundle.not_after.isoformat(),
        "source_id": bundle.source_id,
    }
    if bundle.chain_pem:
        secret_data["chain_pem"] = bundle.chain_pem

    kv_version = int(output_cfg.get("kv_version", 2))
    vc.write_secret_versioned(vault_cl, vault_path, secret_data, kv_version=kv_version)
    logger.info(
        "Certificate material stored in Vault",
        extra={
            "common_name": bundle.common_name,
            "vault_path": vault_path,
            "kv_version": kv_version,
        },
    )
    return vault_path


def _write_to_secrets_manager(
    bundle: CertificateBundle,
    output_cfg: JsonDict,
) -> str:
    """Write PEM material to AWS Secrets Manager."""
    from certmesh.backends import secrets_manager_client as smc

    template: str = output_cfg.get("sm_secret_name_template", "")
    if not template:
        raise ConfigurationError(
            "output destination includes 'secrets_manager' but no "
            "sm_secret_name_template is configured."
        )

    region: str = output_cfg.get("sm_region", "")
    if not region:
        raise ConfigurationError(
            "output destination includes 'secrets_manager' but no sm_region is configured."
        )

    secret_name = template.format(
        order_id=bundle.source_id,
        guid=bundle.source_id,
        cert_arn_short=bundle.source_id,
    )

    secret_data: dict[str, str] = {
        "certificate_pem": bundle.certificate_pem,
        "private_key_pem": bundle.private_key_pem,
        "certificate_pem_b64": bundle.certificate_pem_b64,
        "serial_number": bundle.serial_number,
        "common_name": bundle.common_name,
        "not_after": bundle.not_after.isoformat(),
        "source_id": bundle.source_id,
    }
    if bundle.chain_pem:
        secret_data["chain_pem"] = bundle.chain_pem

    try:
        smc.write_secret(secret_name, secret_data, region)
    except SecretsManagerWriteError:
        raise
    except Exception as exc:
        raise SecretsManagerWriteError(
            f"Failed to write certificate material for '{bundle.common_name}' "
            f"to Secrets Manager secret '{secret_name}': {exc}"
        ) from exc

    logger.info(
        "Certificate material stored in Secrets Manager",
        extra={
            "common_name": bundle.common_name,
            "secret_name": secret_name,
            "region": region,
        },
    )
    return secret_name

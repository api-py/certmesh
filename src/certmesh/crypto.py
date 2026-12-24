"""Keys, signing requests and certificate bundles."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import re
import zipfile

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
from cryptography.x509.oid import NameOID

from certmesh.config import KeyType, SubjectSection
from certmesh.errors import ValidationError
from certmesh.models import Bundle

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey

MAX_ARCHIVE_BYTES = 1_000_000
CERTIFICATE_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)


def generate_key(key_type: KeyType) -> PrivateKey:
    """Create a private key."""
    if key_type.startswith("rsa-"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(key_type[4:]))
    return ec.generate_private_key(ec.SECP256R1() if key_type == "ec-p256" else ec.SECP384R1())


def key_to_pem(key: PrivateKey) -> str:
    """Serialise a key as unencrypted PKCS#8."""
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def key_from_pem(pem: str, passphrase: str = "") -> PrivateKey:
    """Load a key, decrypting it when a passphrase is given."""
    try:
        key = serialization.load_pem_private_key(pem.encode(), passphrase.encode() or None)
    except (ValueError, TypeError) as exc:
        raise ValidationError("the private key cannot be read") from exc
    if not isinstance(key, rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey):
        raise ValidationError("only RSA and elliptic curve keys are supported")
    return key


def build_csr(
    key: PrivateKey, common_name: str, sans: tuple[str, ...], subject: SubjectSection
) -> str:
    """Create a signing request. The common name is always among the alternative names."""
    attributes = [
        (NameOID.COMMON_NAME, common_name),
        (NameOID.ORGANIZATION_NAME, subject.organisation),
        (NameOID.ORGANIZATIONAL_UNIT_NAME, subject.organisational_unit),
        (NameOID.LOCALITY_NAME, subject.locality),
        (NameOID.STATE_OR_PROVINCE_NAME, subject.state),
        (NameOID.COUNTRY_NAME, subject.country),
    ]
    try:
        name = x509.Name([x509.NameAttribute(oid, value) for oid, value in attributes if value])
        alternatives = [_general_name(value) for value in all_names(common_name, sans)]
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(name)
            .add_extension(x509.SubjectAlternativeName(alternatives), critical=False)
            .sign(key, hashes.SHA256())
        )
    except ValueError as exc:
        raise ValidationError(f"the requested name is not valid: {exc}") from exc
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def all_names(common_name: str, sans: tuple[str, ...]) -> tuple[str, ...]:
    """Common name and alternative names without repetition, in order."""
    return tuple(dict.fromkeys((common_name, *sans)))


def load_csr(pem: str) -> x509.CertificateSigningRequest:
    """Load a signing request and check its signature."""
    try:
        csr = x509.load_pem_x509_csr(pem.encode())
    except ValueError as exc:
        raise ValidationError("the signing request cannot be read") from exc
    if not csr.is_signature_valid:
        raise ValidationError("the signature of the signing request is not valid")
    return csr


def csr_names(csr: x509.CertificateSigningRequest) -> tuple[str, tuple[str, ...]]:
    """Common name and alternative names of a signing request."""
    sans = _alternative_names(csr.extensions)
    common_name = _common_name(csr.subject) or next(iter(sans), "")
    if not common_name:
        raise ValidationError("the signing request names no host")
    return common_name, sans


def csr_fingerprint(pem: str) -> str:
    """Stable identifier of a signing request."""
    return hashlib.sha256(load_csr(pem).public_bytes(serialization.Encoding.DER)).hexdigest()


def same_key(csr_pem: str, other_csr_pem: str) -> bool:
    """Whether two signing requests carry the same public key."""
    try:
        return _spki(load_csr(csr_pem).public_key()) == _spki(load_csr(other_csr_pem).public_key())
    except ValidationError:
        return False


def certificate_text(content: bytes) -> str:
    """Return PEM text from a download that is either PEM or a ZIP archive of PEM files."""
    if not zipfile.is_zipfile(io.BytesIO(content)):
        return content.decode("utf-8", errors="replace")
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir()]
        if sum(entry.file_size for entry in entries) > MAX_ARCHIVE_BYTES:
            raise ValidationError("the certificate archive is too large")
        return "\n".join(archive.read(entry).decode("utf-8", "replace") for entry in entries)


def parse_certificates(text: str) -> list[x509.Certificate]:
    """Load every certificate in ``text``, whatever surrounds them."""
    try:
        return [
            x509.load_pem_x509_certificate(block.encode())
            for block in CERTIFICATE_BLOCK.findall(text)
        ]
    except ValueError as exc:
        raise ValidationError("the response contains a malformed certificate") from exc


def bundle_for_csr(text: str, csr_pem: str, private_key_pem: str = "") -> Bundle:
    """Pick the certificate that belongs to ``csr_pem`` and order its chain."""
    wanted = _spki(load_csr(csr_pem).public_key())
    if private_key_pem and _spki(key_from_pem(private_key_pem).public_key()) != wanted:
        raise ValidationError("the private key does not belong to the signing request")
    certificates = parse_certificates(text)
    leaf = next((cert for cert in certificates if _spki(cert.public_key()) == wanted), None)
    if leaf is None:
        raise ValidationError("no returned certificate matches the private key")
    return _bundle(leaf, certificates, private_key_pem)


def bundle_from_pem(text: str, private_key_pem: str = "") -> Bundle:
    """Read a bundle whose leaf is the only certificate that issued none of the others."""
    certificates = parse_certificates(text)
    if private_key_pem:
        wanted = _spki(key_from_pem(private_key_pem).public_key())
        leaves = [cert for cert in certificates if _spki(cert.public_key()) == wanted]
    else:
        leaves = [
            cert
            for cert in certificates
            if not any(other is not cert and _issued(cert, other) for other in certificates)
        ]
    if not leaves:
        raise ValidationError("the response contains no usable certificate")
    return _bundle(leaves[0], certificates, private_key_pem)


def _bundle(
    leaf: x509.Certificate, certificates: list[x509.Certificate], private_key_pem: str
) -> Bundle:
    chain: list[x509.Certificate] = []
    current = leaf
    while issuer := next(
        (
            cert
            for cert in certificates
            if cert != leaf and cert not in chain and _issued(cert, current)
        ),
        None,
    ):
        chain.append(issuer)
        current = issuer
    # A trust store holds the root, so servers should not send it.
    sent = [cert for cert in chain if cert.issuer != cert.subject] or chain
    return Bundle(
        certificate_pem=_pem(leaf),
        chain_pem="".join(_pem(cert) for cert in sent),
        common_name=_common_name(leaf.subject),
        sans=_alternative_names(leaf.extensions),
        serial=f"{leaf.serial_number:x}",
        not_before=leaf.not_valid_before_utc,
        not_after=leaf.not_valid_after_utc,
        private_key_pem=private_key_pem,
    )


def _issued(issuer: x509.Certificate, subject: x509.Certificate) -> bool:
    try:
        subject.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def _spki(key: PublicKeyTypes) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def _common_name(name: x509.Name) -> str:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else ""


def _alternative_names(extensions: x509.Extensions) -> tuple[str, ...]:
    try:
        names = extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ()
    dns = names.get_values_for_type(x509.DNSName)
    addresses = [str(address) for address in names.get_values_for_type(x509.IPAddress)]
    return (*dns, *addresses)


def _general_name(value: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(value))
    except ValueError:
        return x509.DNSName(value)

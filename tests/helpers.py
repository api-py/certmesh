"""Building blocks shared by the tests."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certmesh.app import App, open_app
from certmesh.config import Settings, load_settings
from certmesh.models import IssueRequest, Provider, Submission
from certmesh.resilience import Runtime

START = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


@dataclass
class Clock:
    """Time that passes only when somebody sleeps."""

    seconds: float = 0.0
    pauses: list[float] = field(default_factory=list)

    def sleep(self, seconds: float) -> None:
        self.pauses.append(seconds)
        self.seconds += seconds

    def runtime(self) -> Runtime:
        return Runtime(
            now=lambda: START + timedelta(seconds=self.seconds),
            monotonic=lambda: self.seconds,
            sleep=self.sleep,
            random=lambda: 1.0,
        )


@dataclass(frozen=True)
class Authority:
    """A small certificate authority: a root and an issuing certificate."""

    root: x509.Certificate
    issuer: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    def sign(
        self,
        csr_pem: str,
        *,
        start: datetime = START,
        lifetime: timedelta = timedelta(days=90),
    ) -> str:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        builder = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(self.issuer.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(start)
            .not_valid_after(start + lifetime)
        )
        for extension in csr.extensions:
            builder = builder.add_extension(extension.value, extension.critical)
        return pem(builder.sign(self.key, hashes.SHA256()))

    def bundle(self, csr_pem: str, **options: Any) -> str:
        """Root first, to prove that the order does not matter."""
        return pem(self.root) + pem(self.issuer) + self.sign(csr_pem, **options)


def pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def make_authority() -> Authority:
    def name(value: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])

    def certificate(
        subject: str,
        issuer: str,
        public: ec.EllipticCurvePublicKey,
        signer: ec.EllipticCurvePrivateKey,
    ) -> x509.Certificate:
        return (
            x509.CertificateBuilder()
            .subject_name(name(subject))
            .issuer_name(name(issuer))
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(START - timedelta(days=365))
            .not_valid_after(START + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(signer, hashes.SHA256())
        )

    root_key = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    root = certificate("Test Root", "Test Root", root_key.public_key(), root_key)
    issuer = certificate("Test Issuing", "Test Root", key.public_key(), root_key)
    return Authority(root, issuer, key)


@dataclass
class FakeProvider:
    """An authority in memory that counts what it is asked to do."""

    authority: Authority
    polls_before_issue: int = 0
    lifetime: timedelta = timedelta(days=90)
    submissions: list[IssueRequest] = field(default_factory=list)
    orders: dict[str, str] = field(default_factory=dict)
    polls: int = 0
    before_submit: Callable[[], None] = lambda: None
    after_submit: Callable[[], None] = lambda: None
    now: Callable[[], datetime] = lambda: START

    def submit(self, csr_pem: str, request: IssueRequest) -> Submission:
        self.before_submit()
        self.submissions.append(request)
        reference = f"order-{len(self.submissions)}"
        self.orders[reference] = csr_pem
        self.after_submit()
        return Submission(reference, "pending")

    def poll(self, reference: str, csr_pem: str) -> Submission:
        self.polls += 1
        if self.polls <= self.polls_before_issue:
            return Submission(reference, "pending", message="working")
        text = self.authority.bundle(csr_pem, start=self.now(), lifetime=self.lifetime)
        return Submission(reference, "issued", f"cert-{reference}", text)

    def find(self, csr_pem: str, _request: IssueRequest) -> str | None:
        return next((key for key, value in self.orders.items() if value == csr_pem), None)

    def provider(self, **changes: Any) -> Provider:
        parts: dict[str, Any] = {
            "name": "digicert",
            "submit": self.submit,
            "poll": self.poll,
            "find": self.find,
            "settle_seconds": 60.0,
        }
        return Provider(**(parts | changes))


def settings_for(tmp_path: Path, environ: Mapping[str, str] | None = None) -> Settings:
    base = {
        "CM_STATE_FILESYSTEM_PATH": str(tmp_path / "state"),
        "CM_OUTPUT_FILESYSTEM_PATH": str(tmp_path / "out"),
        "CM_ISSUANCE_KEY_TYPE": "ec-p256",
        "CM_PROVIDERS_ENABLED": "digicert",
    }
    return load_settings(environ=base | dict(environ or {}))


def app_for(
    tmp_path: Path,
    clock: Clock,
    environ: Mapping[str, str] | None = None,
    provider: Provider | None = None,
) -> App:
    """An application on a fake clock, optionally with a fake provider."""
    from dataclasses import replace

    env = dict(environ or {})
    app = open_app(settings_for(tmp_path, env), environ=env, runtime=clock.runtime())
    return replace(app, provider=lambda _name: provider) if provider else app

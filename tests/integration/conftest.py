"""Start real servers on free local ports. Nothing leaves the machine."""

from __future__ import annotations

import functools
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certmesh.crypto import key_to_pem
from tests.helpers import pem

VAULT_TOKEN = "root"


def program(name: str) -> str:
    """Find a program. CI sets a variable so that nothing is skipped there."""
    found = shutil.which(name)
    if found:
        return found
    if os.environ.get("REQUIRE_INTEGRATION"):
        pytest.fail(f"{name} is not installed")
    pytest.skip(f"{name} is not installed")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@contextmanager
def running(command: list[str], ready: Callable[[], bool], **environ: str) -> Iterator[None]:
    env = {**os.environ, **environ, "NO_PROXY": "127.0.0.1,localhost"}
    process = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env
    )
    try:
        deadline = time.monotonic() + 20
        while not ready():
            assert process.poll() is None, f"{command[0]} ended early"
            assert time.monotonic() < deadline, f"{command[0]} did not start"
            time.sleep(0.05)
        yield
    finally:
        process.terminate()
        process.wait(10)


def answers(url: str, **options: object) -> Callable[[], bool]:
    def probe() -> bool:
        try:
            return requests.get(url, timeout=2, **options).ok
        except requests.ConnectionError:
            return False

    return probe


@dataclass(frozen=True)
class Vault:
    url: str

    def call(self, method: str, path: str, **body: object) -> dict:
        response = requests.request(
            method,
            f"{self.url}/v1/{path}",
            json=body,
            headers={"X-Vault-Token": VAULT_TOKEN},
            timeout=10,
        )
        response.raise_for_status()
        return response.json() if response.content else {}


@pytest.fixture(scope="session")
def vault() -> Iterator[Vault]:
    address = f"127.0.0.1:{free_port()}"
    server = Vault(f"http://{address}")
    command = [
        program("vault"),
        "server",
        "-dev",
        f"-dev-root-token-id={VAULT_TOKEN}",
        f"-dev-listen-address={address}",
        "-dev-no-store-token",
    ]
    with running(command, answers(f"{server.url}/v1/sys/health")):
        server.call("POST", "sys/mounts/pki", type="pki")
        server.call("POST", "pki/root/generate/internal", common_name="Test Root", ttl="8760h")
        server.call("POST", "pki/roles/web", allow_any_name=True, key_type="any", ttl="24h")
        policy = 'path "secret/*" {capabilities = ["create","read","update","delete","list"]}'
        server.call("PUT", "sys/policies/acl/certmesh", policy=policy)
        server.call("POST", "sys/auth/approle", type="approle")
        server.call("POST", "auth/approle/role/app", token_policies=["certmesh"], token_ttl="2m")
        yield server


def localhost_certificate(directory: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    (directory / "cert.pem").write_text(pem(certificate))
    (directory / "key.pem").write_text(key_to_pem(key))
    return directory / "cert.pem", directory / "key.pem"


@dataclass(frozen=True)
class Acme:
    directory_url: str
    ca_bundle: str
    webroot: Path


class QuietFiles(SimpleHTTPRequestHandler):
    """A web server that serves the published proofs."""

    def log_message(self, *_args: object) -> None:
        """Stay quiet."""


@pytest.fixture(params=["0", "1"], ids=["validating", "always_valid"])
def acme(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Acme]:
    """Pebble, refusing every fifth nonce on purpose."""
    webroot = tmp_path / "webroot"
    webroot.mkdir()
    files = ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(QuietFiles, directory=str(webroot))
    )
    thread = threading.Thread(target=files.serve_forever)
    certificate, key = localhost_certificate(tmp_path)
    port = free_port()
    config = tmp_path / "pebble.json"
    config.write_text(
        json.dumps(
            {
                "pebble": {
                    "listenAddress": f"127.0.0.1:{port}",
                    "managementListenAddress": f"127.0.0.1:{free_port()}",
                    "certificate": str(certificate),
                    "privateKey": str(key),
                    "httpPort": files.server_port,
                    "tlsPort": free_port(),
                    "ocspResponderURL": "",
                    "externalAccountBindingRequired": False,
                }
            }
        )
    )
    address = f"https://127.0.0.1:{port}/dir"
    command = [program("pebble"), "-config", str(config)]
    thread.start()
    try:
        with running(
            command,
            answers(address, verify=str(certificate)),
            PEBBLE_VA_ALWAYS_VALID=request.param,
            PEBBLE_VA_NOSLEEP="1",
            PEBBLE_WFE_NONCEREJECT="20",
        ):
            yield Acme(address, str(certificate), webroot)
    finally:
        files.shutdown()
        thread.join()
        files.server_close()

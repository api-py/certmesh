from __future__ import annotations

import io
import zipfile

import pytest

from certmesh.crypto import (
    build_csr,
    bundle_for_csr,
    bundle_from_pem,
    certificate_text,
    csr_fingerprint,
    csr_names,
    generate_key,
    key_from_pem,
    key_to_pem,
    load_csr,
    parse_certificates,
    same_key,
)
from certmesh.errors import ValidationError
from tests.helpers import Authority, settings_for


@pytest.fixture
def subject(tmp_path):
    return settings_for(tmp_path).issuance.subject


@pytest.fixture
def pair(subject):
    key = generate_key("ec-p256")
    return key_to_pem(key), build_csr(
        key, "api.example.com", ("www.example.com", "10.0.0.1"), subject
    )


@pytest.mark.parametrize("kind", ["rsa-2048", "ec-p256", "ec-p384"])
def test_keys_round_trip(kind):
    text = key_to_pem(generate_key(kind))
    assert key_to_pem(key_from_pem(text)) == text


def test_csr_carries_every_name(pair):
    names = csr_names(load_csr(pair[1]))
    assert names == ("api.example.com", ("api.example.com", "www.example.com", "10.0.0.1"))


def test_bundle_is_verified_and_ordered(pair, authority: Authority):
    bundle = bundle_for_csr(authority.bundle(pair[1]), pair[1], pair[0])
    assert bundle.common_name == "api.example.com"
    chain = parse_certificates(bundle.chain_pem)
    assert chain == [authority.issuer]
    assert "PRIVATE" not in repr(bundle)


def test_foreign_certificate_is_refused(pair, subject, authority: Authority):
    other = build_csr(generate_key("ec-p256"), "api.example.com", (), subject)
    with pytest.raises(ValidationError, match="matches the private key"):
        bundle_for_csr(authority.bundle(other), pair[1], pair[0])
    with pytest.raises(ValidationError, match="does not belong"):
        bundle_for_csr(authority.bundle(pair[1]), pair[1], key_to_pem(generate_key("ec-p256")))


def test_leaf_is_found_without_a_key(pair, authority: Authority):
    assert bundle_from_pem(authority.bundle(pair[1])).common_name == "api.example.com"
    with pytest.raises(ValidationError):
        bundle_from_pem("nothing")


def test_downloads_may_be_zip_or_pem(pair, authority: Authority):
    text = authority.bundle(pair[1])
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a/bundle.pem", text)
    assert parse_certificates(certificate_text(buffer.getvalue())) == parse_certificates(text)
    assert certificate_text(text.encode()) == text


def test_huge_archives_are_refused():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb", b"0" * 2_000_000)
    with pytest.raises(ValidationError, match="too large"):
        certificate_text(buffer.getvalue())


def test_same_key(pair, subject):
    assert same_key(pair[1], pair[1])
    assert not same_key(pair[1], build_csr(generate_key("ec-p256"), "a.example", (), subject))
    assert not same_key(pair[1], "garbage")
    assert len(csr_fingerprint(pair[1])) == 64


@pytest.mark.parametrize("load", [load_csr, key_from_pem])
def test_garbage_is_a_validation_error(load):
    with pytest.raises(ValidationError):
        load("garbage")


def test_bad_names_are_refused(subject):
    with pytest.raises(ValidationError, match="not valid"):
        build_csr(generate_key("ec-p256"), "x" * 65, (), subject)


def test_malformed_certificate():
    with pytest.raises(ValidationError):
        parse_certificates("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")

from __future__ import annotations

import pytest
from botocore.exceptions import (
    ClientError,
    ConnectTimeoutError,
    CredentialRetrievalError,
    EndpointConnectionError,
    NoCredentialsError,
    ReadTimeoutError,
)
from cryptography.hazmat.primitives import serialization
from moto import mock_aws

from certmesh import aws
from certmesh.config import load_settings
from certmesh.crypto import build_csr, generate_key
from certmesh.errors import (
    AuthenticationError,
    ConfigurationError,
    NotFoundError,
    OutcomeUnknownError,
    RejectedError,
    TransientError,
)
from certmesh.models import CertificateQuery, IssueRequest
from certmesh.providers.acm import make_acm, make_acm_operations, make_acm_pca
from certmesh.resilience import make_upstream
from tests.helpers import app_for, settings_for


def client_error(code: str, status: int = 400) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": "m"},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        "op",
    )


@pytest.fixture
def call_with(tmp_path, clock, monkeypatch):
    """A real call function around a client that fails as told."""

    def make(*outcomes):
        pending = list(outcomes)

        class Client:
            def operation(self, **_parameters):
                outcome = pending.pop(0)
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

        class Session:
            def client(self, *_args, **_options):
                return Client()

        monkeypatch.setattr(aws.boto3.session, "Session", Session)
        settings = settings_for(tmp_path)
        upstream = make_upstream("aws", settings.resilience, clock.runtime())
        return aws.make_aws_call("acm", "eu-west-2", settings.http, upstream), pending

    return make


@pytest.mark.parametrize(
    "fault",
    [
        client_error("ThrottlingException"),
        client_error("InternalFailure", 500),
        ConnectTimeoutError(endpoint_url="x"),
        EndpointConnectionError(endpoint_url="x"),
        ReadTimeoutError(endpoint_url="x"),
        CredentialRetrievalError(provider="ecs", error_msg="busy"),
    ],
)
def test_transient_faults_are_retried(call_with, fault):
    call, _ = call_with(fault, {"ok": True})
    assert call("operation") == {"ok": True}


@pytest.mark.parametrize(
    ("fault", "kind"),
    [
        (client_error("AccessDeniedException"), AuthenticationError),
        (client_error("ResourceNotFoundException"), NotFoundError),
        (client_error("LimitExceededException"), RejectedError),
        (NoCredentialsError(), AuthenticationError),
    ],
)
def test_final_faults_are_not(call_with, fault, kind):
    call, pending = call_with(fault, {"ok": True})
    with pytest.raises(kind):
        call("operation")
    assert len(pending) == 1


def test_creating_calls_are_not_repeated_blindly(call_with):
    call, _ = call_with(ReadTimeoutError(endpoint_url="x"), {})
    with pytest.raises(OutcomeUnknownError):
        call("operation", idempotent=False)


def test_missing_region(tmp_path, clock, monkeypatch):
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    app = app_for(tmp_path, clock, {"CM_PROVIDERS_ENABLED": "acm"})
    with pytest.raises(ConfigurationError, match="CM_AWS_REGION"):
        app.provider("acm")


@mock_aws
def test_acm_request_records_publish_and_delete(tmp_path, clock):
    settings = settings_for(tmp_path)
    upstream = make_upstream("aws", settings.resilience, clock.runtime())
    route53 = aws.make_aws_call("route53", "eu-west-2", settings.http, upstream)
    zone = route53("create_hosted_zone", Name="example.com", CallerReference="1")
    zone_id = zone["HostedZone"]["Id"].removeprefix("/hostedzone/")
    app = app_for(
        tmp_path, clock, {"CM_PROVIDERS_ENABLED": "acm", "CM_ACM_HOSTED_ZONE_ID": zone_id}
    )
    operations, provider = app.acm(), app.provider("acm")
    arn = operations.request(IssueRequest("a.example.com", ("b.example.com",)), False)
    assert operations.request(IssueRequest("a.example.com", ("b.example.com",)), False) == arn
    assert [item.id for item in provider.list_certificates(CertificateQuery("a.exa"))] == [arn]
    assert "b.example.com" in provider.describe(arn).sans
    assert operations.publish(arn) == len(operations.records(arn)) == 2
    operations.delete(arn)
    assert list(provider.list_certificates(CertificateQuery())) == []
    with pytest.raises(NotFoundError):
        provider.describe(arn)


def test_acm_listing_asks_for_every_key_type_and_page():
    asked = []

    def call(_operation, **parameters):
        asked.append(dict(parameters))
        entry = {"CertificateArn": f"arn{len(asked)}", "DomainName": "a", "Status": "ISSUED"}
        more = {"NextToken": "n"} if len(asked) == 1 else {}
        return {"CertificateSummaryList": [entry], **more}

    found = list(make_acm(call).list_certificates(CertificateQuery(status="issued")))
    assert [item.id for item in found] == ["arn1", "arn2"]
    assert "EC_prime256v1" in asked[0]["Includes"]["keyTypes"]
    assert asked[1]["NextToken"] == "n"


def test_acm_export_decrypts_the_key(authority):
    key = generate_key("rsa-2048")
    subject = load_settings(environ={}).issuance.subject
    chain = authority.bundle(build_csr(key, "a.example", (), subject))
    used = set()

    def call(_operation, **parameters):
        used.add(parameters["Passphrase"])
        encrypted = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(parameters["Passphrase"]),
        ).decode()
        return {"Certificate": chain, "PrivateKey": encrypted}

    bundle = make_acm_operations(call, call, load_settings(environ={}).acm).export("arn")
    assert bundle.private_key_pem.startswith("-----BEGIN PRIVATE KEY-----")
    [passphrase] = used
    assert 4 <= len(passphrase) <= 128
    assert not set(b"#$%") & set(passphrase)  # AWS refuses these


def test_acm_waits_for_validation_records():
    def call(_operation, **_parameters):
        return {"Certificate": {"DomainValidationOptions": [{"ValidationMethod": "DNS"}]}}

    operations = make_acm_operations(call, call, load_settings(environ={}).acm)
    with pytest.raises(TransientError):
        operations.records("arn")
    with pytest.raises(ConfigurationError, match="CM_ACM_HOSTED_ZONE_ID"):
        operations.publish("arn")


def test_private_ca(authority):
    settings = load_settings(
        environ={"CM_ACM_PCA_CA_ARN": "arn:ca", "CM_ACM_PCA_TEMPLATE_ARN": "t"}
    )
    csr = build_csr(generate_key("ec-p256"), "a.example", (), settings.issuance.subject)
    calls = []

    def call(operation, **parameters):
        calls.append((operation, parameters))
        if operation == "issue_certificate":
            return {"CertificateArn": "arn:c"}
        if operation == "get_certificate" and len(calls) == 2:
            raise TransientError("wait", code=aws.IN_PROGRESS)
        return {"Certificate": authority.sign(csr), "CertificateChain": ""}

    provider = make_acm_pca(call, settings.acm_pca)
    submission = provider.submit(csr, IssueRequest("a.example"))
    provider.submit(csr, IssueRequest("a.example"))
    assert calls[0][1]["IdempotencyToken"] == calls[1][1]["IdempotencyToken"]
    del calls[1]
    assert provider.poll(submission.reference, csr).state == "pending"
    assert provider.poll(submission.reference, csr).state == "issued"
    provider.revoke("arn:c", "superseded", "")
    serial = calls[-1][1]["CertificateSerial"]
    assert all(len(part) == 2 for part in serial.split(":"))
    with pytest.raises(ConfigurationError, match="CM_ACM_PCA_CA_ARN"):
        make_acm_pca(call, load_settings(environ={}).acm_pca).download("arn")


def test_private_ca_passes_other_faults_on():
    def call(_operation, **_parameters):
        raise TransientError("down")

    settings = load_settings(environ={"CM_ACM_PCA_CA_ARN": "arn:ca"}).acm_pca
    with pytest.raises(TransientError):
        make_acm_pca(call, settings).poll("arn", "")

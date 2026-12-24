"""AWS Certificate Manager and AWS Private CA.

ACM creates keys itself, so it takes no signing request. Its own operations are
in :class:`AcmOperations`. The Private CA signs requests like any other
authority.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from certmesh.aws import IN_PROGRESS, AwsCall
from certmesh.config import AcmPcaSection, AcmSection
from certmesh.crypto import bundle_from_pem, key_from_pem, key_to_pem
from certmesh.errors import ConfigurationError, TransientError
from certmesh.models import (
    Bundle,
    Certificate,
    CertificateQuery,
    IssueRequest,
    Provider,
    RevocationReason,
    Submission,
)
from certmesh.providers.parsing import matches, moment, names
from certmesh.state import content_token

# Without this filter AWS returns only RSA 1024 and RSA 2048 certificates.
KEY_TYPES = [
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
]
ACM_REASONS: Mapping[RevocationReason, str] = {
    "unspecified": "UNSPECIFIED",
    "key_compromise": "KEY_COMPROMISE",
    "affiliation_changed": "AFFILIATION_CHANGED",
    "superseded": "SUPERSEDED",
    "cessation_of_operation": "CESSATION_OF_OPERATION",
}


@dataclass(frozen=True, slots=True)
class AcmOperations:
    """What ACM offers beyond the common provider interface."""

    request: Callable[[IssueRequest, bool], str]
    records: Callable[[str], list[dict[str, str]]]
    publish: Callable[[str], int]
    export: Callable[[str], Bundle]
    renew: Callable[[str], None]
    delete: Callable[[str], None]


def make_acm(call: AwsCall) -> Provider:
    """Create the provider for certificates that ACM manages."""

    def list_certificates(query: CertificateQuery) -> Iterator[Certificate]:
        parameters: dict[str, Any] = {"Includes": {"keyTypes": KEY_TYPES}, "MaxItems": 100}
        if query.status:
            parameters["CertificateStatuses"] = [query.status.upper()]
        while True:
            page = call("list_certificates", **parameters)
            for entry in page.get("CertificateSummaryList", []):
                if matches(query.common_name, entry.get("DomainName", "")):
                    yield _summary(entry)
            if not page.get("NextToken"):
                return
            parameters["NextToken"] = page["NextToken"]

    def describe(certificate_id: str) -> Certificate:
        body = call("describe_certificate", CertificateArn=certificate_id)["Certificate"]
        return _summary(
            {**body, "SubjectAlternativeNameSummaries": body.get("SubjectAlternativeNames", ())}
        )

    def download(certificate_id: str) -> str:
        body = call("get_certificate", CertificateArn=certificate_id)
        return f"{body['Certificate']}\n{body.get('CertificateChain', '')}"

    def revoke(certificate_id: str, reason: RevocationReason, _comment: str) -> None:
        call(
            "revoke_certificate",
            CertificateArn=certificate_id,
            RevocationReason=ACM_REASONS[reason],
        )

    def check() -> None:
        call("list_certificates", MaxItems=1)

    return Provider(
        name="acm",
        check=check,
        list_certificates=list_certificates,
        describe=describe,
        download=download,
        revoke=revoke,
    )


def make_acm_operations(call: AwsCall, route53: AwsCall, settings: AcmSection) -> AcmOperations:
    """Create the operations that only ACM has."""

    def request(wanted: IssueRequest, exportable: bool) -> str:
        parameters: dict[str, Any] = {
            "DomainName": wanted.common_name,
            "ValidationMethod": settings.validation_method,
            "KeyAlgorithm": settings.key_algorithm,
            # The same request within an hour returns the same certificate.
            "IdempotencyToken": content_token(repr(wanted)).replace("-", ""),
        }
        if wanted.sans:
            parameters["SubjectAlternativeNames"] = list(wanted.sans)
        if exportable:
            parameters["Options"] = {"Export": "ENABLED"}
        return str(call("request_certificate", **parameters)["CertificateArn"])

    def records(certificate_id: str) -> list[dict[str, str]]:
        body = call("describe_certificate", CertificateArn=certificate_id)["Certificate"]
        options = body.get("DomainValidationOptions", [])
        if any(
            option.get("ValidationMethod") == "DNS" and "ResourceRecord" not in option
            for option in options
        ):
            raise TransientError("acm: AWS has not prepared the validation records yet")
        found = [option["ResourceRecord"] for option in options if "ResourceRecord" in option]
        unique = {record["Name"]: record for record in found}
        return [
            {"name": name, "type": record["Type"], "value": record["Value"]}
            for name, record in unique.items()
        ]

    def publish(certificate_id: str) -> int:
        if not settings.hosted_zone_id:
            raise ConfigurationError("acm.hosted_zone_id (CM_ACM_HOSTED_ZONE_ID) is not set")
        wanted = records(certificate_id)
        if not wanted:
            raise ConfigurationError(f"acm: {certificate_id} needs no DNS validation")
        changes = [
            {
                "Action": "UPSERT",
                "ResourceRecordSet": {
                    "Name": record["name"],
                    "Type": record["type"],
                    "TTL": 300,
                    "ResourceRecords": [{"Value": record["value"]}],
                },
            }
            for record in wanted
        ]
        route53(
            "change_resource_record_sets",
            HostedZoneId=settings.hosted_zone_id,
            ChangeBatch={"Changes": changes},
        )
        return len(changes)

    def export(certificate_id: str) -> Bundle:
        # Protects the key on its way to this process only, so nobody needs to know it.
        passphrase = secrets.token_urlsafe(48)
        body = call(
            "export_certificate",
            CertificateArn=certificate_id,
            Passphrase=passphrase.encode(),
        )
        key = key_to_pem(key_from_pem(body["PrivateKey"], passphrase))
        return bundle_from_pem(f"{body['Certificate']}\n{body.get('CertificateChain', '')}", key)

    def renew(certificate_id: str) -> None:
        call("renew_certificate", CertificateArn=certificate_id)

    def delete(certificate_id: str) -> None:
        call("delete_certificate", CertificateArn=certificate_id)

    return AcmOperations(request, records, publish, export, renew, delete)


def make_acm_pca(call: AwsCall, settings: AcmPcaSection) -> Provider:
    """Create the AWS Private CA provider. Its reference is the certificate ARN."""

    def authority() -> str:
        if not settings.ca_arn:
            raise ConfigurationError("acm_pca.ca_arn (CM_ACM_PCA_CA_ARN) is not set")
        return settings.ca_arn

    def submit(csr_pem: str, _request: IssueRequest) -> Submission:
        optional = {"TemplateArn": settings.template_arn} if settings.template_arn else {}
        body = call(
            "issue_certificate",
            CertificateAuthorityArn=authority(),
            Csr=csr_pem.encode(),
            SigningAlgorithm=settings.signing_algorithm,
            Validity={"Value": settings.validity_days, "Type": "DAYS"},
            IdempotencyToken=content_token(csr_pem),
            **optional,
        )
        arn = str(body["CertificateArn"])
        return Submission(arn, "pending", arn)

    def poll(reference: str, _csr_pem: str) -> Submission:
        try:
            return Submission(reference, "issued", reference, download(reference))
        except TransientError as exc:
            if exc.code != IN_PROGRESS:
                raise
            return Submission(reference, "pending", reference, message="in progress")

    def download(certificate_id: str) -> str:
        body = call(
            "get_certificate",
            CertificateAuthorityArn=authority(),
            CertificateArn=certificate_id,
        )
        return f"{body['Certificate']}\n{body.get('CertificateChain', '')}"

    def describe(certificate_id: str) -> Certificate:
        bundle = bundle_from_pem(download(certificate_id))
        return Certificate(
            provider="acm-pca",
            id=certificate_id,
            common_name=bundle.common_name,
            reference=certificate_id,
            sans=bundle.sans,
            serial=bundle.serial,
            status="issued",
            not_before=bundle.not_before,
            not_after=bundle.not_after,
        )

    def revoke(certificate_id: str, reason: RevocationReason, _comment: str) -> None:
        digits = describe(certificate_id).serial
        padded = digits.zfill(len(digits) + len(digits) % 2)
        call(
            "revoke_certificate",
            CertificateAuthorityArn=authority(),
            CertificateSerial=":".join(padded[i : i + 2] for i in range(0, len(padded), 2)),
            RevocationReason=ACM_REASONS[reason],
        )

    def check() -> None:
        authority()  # the role may issue without being allowed to look at the authority

    return Provider(
        name="acm-pca",
        check=check,
        describe=describe,
        submit=submit,
        poll=poll,
        download=download,
        revoke=revoke,
        repeatable=True,
    )


def _summary(entry: dict[str, Any]) -> Certificate:
    arn = str(entry["CertificateArn"])
    # The listing and the description name this option differently.
    option = entry.get("ExportOption") or (entry.get("Options") or {}).get("Export")
    details = {
        "exportable": str(entry.get("Type") == "PRIVATE" or option == "ENABLED").lower(),
        "type": str(entry.get("Type", "")),
        "in_use": str(entry.get("InUse", bool(entry.get("InUseBy")))).lower(),
        "renewal": str(entry.get("RenewalEligibility", "")),
    }
    return Certificate(
        provider="acm",
        id=arn,
        common_name=str(entry.get("DomainName", "")),
        reference=arn,
        sans=names(entry.get("SubjectAlternativeNameSummaries") or ()),
        serial=str(entry.get("Serial", "")).replace(":", ""),
        status=str(entry.get("Status", "")).lower(),
        not_before=moment(entry.get("NotBefore")),
        not_after=moment(entry.get("NotAfter")),
        attributes={key: value for key, value in details.items() if value},
    )

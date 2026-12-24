from __future__ import annotations

import json
import re

import pytest
import requests
import responses
from responses import matchers

from certmesh.crypto import build_csr, generate_key
from certmesh.errors import (
    AuthenticationError,
    ConfigurationError,
    InputError,
    OutcomeUnknownError,
    TransientError,
)
from certmesh.issuance import open_requests
from certmesh.models import CertificateQuery, IssueRequest
from certmesh.renewal import finish, issue
from tests.helpers import START, Authority, app_for

BASE = "https://www.digicert.com/services/v2"
ENV = {
    "CM_DIGICERT_API_KEY": "key",
    "CM_DIGICERT_PRODUCT": "ssl_basic",
    "CM_DIGICERT_ORGANISATION_ID": "7",
}


@pytest.fixture
def app(tmp_path, clock):
    return app_for(tmp_path, clock, ENV)


@pytest.fixture
def csr(app):
    return build_csr(generate_key("ec-p256"), "a.example", (), app.settings.issuance.subject)


def sent_orders() -> list[dict]:
    return [
        json.loads(call.request.body) for call in responses.calls if call.request.method == "POST"
    ]


@responses.activate
def test_order_follows_the_configuration(app, authority: Authority):
    responses.post(f"{BASE}/order/certificate/ssl_basic", json={"id": 42}, status=201)
    responses.get(f"{BASE}/order/certificate/42", json={"status": "processing"})
    responses.get(
        f"{BASE}/order/certificate/42", json={"status": "issued", "certificate": {"id": 9}}
    )

    def download(_request):
        csr = sent_orders()[0]["certificate"]["csr"]
        return 200, {"Content-Type": "application/x-pem-file"}, authority.bundle(csr)

    responses.add_callback("GET", f"{BASE}/certificate/9/download/format/pem_all", download)
    issued = issue(app, "digicert", IssueRequest("a.example", ("b.example",), renewal_of="41"))
    [order] = sent_orders()
    assert order["order_validity"] == {"days": 199}
    assert order["organization"] == {"id": 7}
    assert order["renewal_of_order_id"] == 41
    assert order["certificate"]["dns_names"] == ["a.example", "b.example"]
    assert (issued.reference, issued.certificate_id) == ("42", "9")
    assert responses.calls[0].request.headers["X-DC-DEVKEY"] == "key"


@responses.activate
def test_a_timeout_never_orders_twice(app, clock, authority):
    """The defect that made 3.0 pay twice."""
    responses.post(f"{BASE}/order/certificate/ssl_basic", body=requests.ReadTimeout("slow"))
    with pytest.raises(OutcomeUnknownError):
        issue(app, "digicert", IssueRequest("a.example"))
    [recorded] = open_requests(app.store())
    clock.seconds += 1000
    responses.get(f"{BASE}/order/certificate", json={"orders": [{"id": 5}], "page": {"total": 1}})
    responses.get(
        f"{BASE}/order/certificate/5",
        json={"status": "issued", "certificate": {"id": 9, "csr": recorded.csr_pem}},
    )
    responses.get(
        f"{BASE}/certificate/9/download/format/pem_all", body=authority.bundle(recorded.csr_pem)
    )
    assert finish(app, recorded).reference == "5"
    assert len(sent_orders()) == 1


@responses.activate
def test_lookup_ignores_other_orders_and_admits_doubt(app, csr):
    responses.get(f"{BASE}/order/certificate", json={"orders": [{"id": 5}], "page": {"total": 1}})
    other = build_csr(generate_key("ec-p256"), "a.example", (), app.settings.issuance.subject)
    responses.get(f"{BASE}/order/certificate/5", json={"certificate": {"csr": other}})
    responses.get(f"{BASE}/order/certificate/5", json={"certificate": {}})
    find = app.provider("digicert").find
    assert find(csr, IssueRequest("a.example")) is None
    with pytest.raises(OutcomeUnknownError, match="CertCentral"):
        find(csr, IssueRequest("a.example"))


@responses.activate
def test_listing_reads_every_page(app):
    def page(request):
        offset = int(request.params["offset"])
        numbers = range(offset, min(offset + 100, 250))
        orders = [
            {
                "id": 1000 + number,
                "status": "issued",
                "product": {"name": "Basic"},
                "certificate": {
                    "id": number + 1,
                    "common_name": f"h{number}.example",
                    "dns_names": [f"h{number}.example"],
                    "valid_till": "2027-01-01",
                },
            }
            for number in numbers
        ]
        return 200, {}, json.dumps({"orders": orders, "page": {"total": 250}})

    responses.add_callback("GET", f"{BASE}/order/certificate", page)
    found = list(app.provider("digicert").list_certificates(CertificateQuery(status="issued")))
    assert len(found) == 250
    assert found[0].not_after.year == 2027
    assert (found[0].id, found[0].reference) == ("1", "1000")


@responses.activate
def test_describe_and_revoke(app):
    responses.get(
        f"{BASE}/certificate/9",
        json={"id": 9, "order_id": 5, "common_name": "a", "dns_names": [{"name": "a"}]},
    )
    responses.put(
        f"{BASE}/certificate/9/revoke",
        status=204,
        match=[
            matchers.json_params_matcher(
                {
                    "revocation_reason": "affiliation_change",
                    "comments": "moved",
                    "skip_approval": True,
                }
            )
        ],
    )
    provider = app.provider("digicert")
    assert provider.describe("9").reference == "5"
    provider.revoke("9", "affiliation_changed", "moved")


@pytest.mark.parametrize("bad", ["../1", "1/revoke", "", "٣"])
def test_identifiers_are_checked(app, bad: str):
    with pytest.raises(InputError):
        app.provider("digicert").describe(bad)


@pytest.mark.parametrize("status", ["rejected", "canceled"])
@responses.activate
def test_rejected_orders(app, csr, status: str):
    responses.get(f"{BASE}/order/certificate/5", json={"status": status})
    assert app.provider("digicert").poll("5", csr).state == "rejected"


@responses.activate
def test_incomplete_answers(app, csr):
    responses.post(f"{BASE}/order/certificate/ssl_basic", json={})
    with pytest.raises(OutcomeUnknownError):
        app.provider("digicert").submit(csr, IssueRequest("a.example"))
    responses.get(re.compile(f"{BASE}/certificate/9/.*"), body="not ready")
    with pytest.raises(TransientError):
        app.provider("digicert").download("9")


def test_missing_settings(tmp_path, clock, csr):
    bare = app_for(tmp_path, clock)
    with pytest.raises(ConfigurationError, match="CM_DIGICERT_PRODUCT"):
        bare.provider("digicert").submit(csr, IssueRequest("a.example"))
    with pytest.raises(ConfigurationError, match="CM_DIGICERT_API_KEY"):
        bare.provider("digicert").describe("1")


@responses.activate
def test_refused_key(app):
    responses.get(f"{BASE}/certificate/9", status=401)
    with pytest.raises(AuthenticationError):
        app.provider("digicert").describe("9")


@responses.activate
def test_api_key_from_vault(tmp_path, clock):
    vault = {
        "CM_VAULT_URL": "https://vault.example",
        "CM_VAULT_AUTH_METHOD": "token",
        "CM_VAULT_TOKEN": "t",
        "CM_DIGICERT_API_KEY_VAULT_PATH": "certmesh/digicert",
    }
    responses.get(
        "https://vault.example/v1/secret/data/certmesh/digicert",
        json={"data": {"data": {"api_key": "from-vault"}, "metadata": {"version": 1}}},
    )
    responses.get(f"{BASE}/certificate/9", json={"id": 9})
    app_for(tmp_path, clock, vault).provider("digicert").describe("9")
    assert responses.calls[1].request.headers["X-DC-DEVKEY"] == "from-vault"


@responses.activate
def test_lookup_reads_every_recent_order(app, csr):
    """Old orders for the same name once hid the new one, which led to a second order."""
    old = [{"id": number, "date_created": "2025-01-01T00:00:00+00:00"} for number in range(1, 61)]
    new = {"id": 99, "date_created": START.isoformat()}
    responses.get(f"{BASE}/order/certificate", json={"orders": [*old, new], "page": {"total": 61}})
    responses.get(f"{BASE}/order/certificate/99", json={"certificate": {"csr": csr}})
    find = app.provider("digicert").find
    assert find(csr, IssueRequest("a.example", requested_at=START)) == "99"
    with pytest.raises(OutcomeUnknownError, match="61 recent orders"):
        find(csr, IssueRequest("a.example"))


@responses.activate
def test_an_issued_order_without_its_certificate_is_not_lost(app, csr):
    responses.get(
        f"{BASE}/order/certificate/5", json={"status": "issued", "certificate": {"id": 9}}
    )
    responses.get(f"{BASE}/certificate/9/download/format/pem_all", status=404)
    with pytest.raises(TransientError, match="not available yet"):
        app.provider("digicert").poll("5", csr)

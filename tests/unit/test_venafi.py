"""Venafi, with its slowness as the main character."""

from __future__ import annotations

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
import responses

from certmesh.crypto import build_csr, generate_key
from certmesh.errors import (
    AuthenticationError,
    ConfigurationError,
    InputError,
    NotFoundError,
    OutcomeUnknownError,
    RejectedError,
    TransientError,
)
from certmesh.issuance import open_requests
from certmesh.models import CertificateQuery, IssueRequest
from certmesh.renewal import finish, issue
from tests.helpers import app_for

BASE = "https://tpp.example"
DN = "\\VED\\Policy\\Web\\a.example"
GUID = "{0f8fad5b-d9cb-469f-a165-70867728950e}"
ENV = {
    "CM_PROVIDERS_ENABLED": "venafi",
    "CM_VENAFI_BASE_URL": BASE,
    "CM_VENAFI_USERNAME": "svc",
    "CM_VENAFI_PASSWORD": "pw",
    "CM_VENAFI_POLICY_DN": "\\VED\\Policy\\Web",
}


@pytest.fixture
def app(tmp_path, clock):
    return app_for(tmp_path, clock, ENV)


@pytest.fixture
def tpp():
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        mock.post(f"{BASE}/vedauth/authorize/oauth", json={"access_token": "t", "expires_in": 900})
        yield mock


@pytest.fixture
def csr_pem(app):
    return build_csr(generate_key("ec-p256"), "a.example", (), app.settings.issuance.subject)


def bodies(tpp, path: str) -> list[dict]:
    return [json.loads(c.request.body) for c in tpp.calls if c.request.url == f"{BASE}{path}"]


def data(text: str) -> dict:
    return {"CertificateData": base64.b64encode(text.encode()).decode()}


def test_request_wait_and_retrieve(app, tpp, authority):
    tpp.post(f"{BASE}/vedsdk/certificates/request", json={"CertificateDN": DN, "Guid": GUID})
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", status=202, json={"Status": "Post CSR"})

    def ready(_request):
        csr = bodies(tpp, "/vedsdk/certificates/request")[0]["PKCS10"]
        return 200, {}, json.dumps(data(authority.bundle(csr)))

    tpp.add_callback("POST", f"{BASE}/vedsdk/certificates/retrieve", ready)
    issued = issue(app, "venafi", IssueRequest("a.example"))
    [sent] = bodies(tpp, "/vedsdk/certificates/request")
    assert (sent["PolicyDN"], sent["ObjectName"]) == ("\\VED\\Policy\\Web", "a.example")
    assert (issued.reference, issued.certificate_id) == (DN, GUID)
    assert not bodies(tpp, "/vedsdk/certificates/renew")


def test_a_lost_answer_is_found_by_name(app, tpp, clock, authority):
    tpp.post(f"{BASE}/vedsdk/certificates/request", body=requests.ReadTimeout("60 s"))
    with pytest.raises(OutcomeUnknownError):
        issue(app, "venafi", IssueRequest("a.example"))
    [recorded] = open_requests(app.store())
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", json=data(authority.bundle(recorded.csr_pem)))
    clock.seconds += 721
    assert finish(app, recorded).reference == DN
    assert len(bodies(tpp, "/vedsdk/certificates/request")) == 1


def test_renewal_waits_for_the_new_certificate(app, tpp, authority):
    subject = app.settings.issuance.subject
    old = build_csr(generate_key("ec-p256"), "a.example", (), subject)
    new = build_csr(generate_key("ec-p256"), "a.example", (), subject)
    tpp.post(f"{BASE}/vedsdk/certificates/renew", json={"Success": True})
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", json=data(authority.bundle(old)))
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", json=data(authority.bundle(new)))
    provider = app.provider("venafi")
    wanted = IssueRequest("a.example", renewal_of=DN)
    assert provider.submit(new, wanted).reference == DN
    with pytest.raises(NotFoundError, match="previous certificate"):
        provider.poll(DN, new)
    assert provider.poll(DN, new).state == "issued"


def test_lookup_of_an_unknown_request(app, tpp):
    csr = build_csr(generate_key("ec-p256"), "a.example", (), app.settings.issuance.subject)
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", status=400, json={"Error": "does not exist"})
    assert app.provider("venafi").find(csr, IssueRequest("a.example")) is None


def test_download_does_not_renew(app, tpp, authority):
    """In 3.0 this command renewed the certificate."""
    csr = build_csr(generate_key("ec-p256"), "a.example", (), app.settings.issuance.subject)
    tpp.get(
        f"{BASE}/vedsdk/certificates/{GUID}", json={"DN": DN, "CertificateDetails": {"CN": "a"}}
    )
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", json=data(authority.bundle(csr)))
    assert "BEGIN CERTIFICATE" in app.provider("venafi").download(GUID)
    assert not bodies(tpp, "/vedsdk/certificates/renew")


def test_download_before_it_is_ready(app, tpp):
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", status=202, json={"Status": "busy"})
    with pytest.raises(TransientError):
        app.provider("venafi").download(DN)


def test_listing_reads_every_page(app, tpp):
    def page(request):
        offset = int(request.params["Offset"])
        entries = [
            {
                "DN": f"{DN}{n}",
                "Guid": GUID,
                "X509": {"CN": f"h{n}", "ValidTo": "2027-01-01T00:00:00Z"},
            }
            for n in range(offset, min(offset + 100, 230))
        ]
        return 200, {}, json.dumps({"Certificates": entries})

    tpp.add_callback("GET", f"{BASE}/vedsdk/certificates/", page)
    assert len(list(app.provider("venafi").list_certificates(CertificateQuery()))) == 230


def test_tickets_are_approved_on_request(tmp_path, clock, tpp):
    app = app_for(tmp_path, clock, ENV | {"CM_VENAFI_APPROVE_TICKETS": "true"})
    tpp.post(f"{BASE}/vedsdk/workflow/ticket/enumerate", json={"GUIDs": ["t1"]})
    tpp.post(f"{BASE}/vedsdk/workflow/ticket/updatestatus", json={"Result": 1})
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", status=202, json={"Status": "busy"})
    app.provider("venafi").poll(DN, "")
    assert bodies(tpp, "/vedsdk/workflow/ticket/updatestatus")[0]["Status"] == "Approved"


def test_revoke(app, tpp):
    tpp.post(f"{BASE}/vedsdk/certificates/revoke", json={"Success": True})
    tpp.post(f"{BASE}/vedsdk/certificates/revoke", json={"Success": False, "Error": "no"})
    revoke = app.provider("venafi").revoke
    revoke(DN, "superseded", "c")
    with pytest.raises(RejectedError, match="no"):
        revoke(DN, "superseded", "c")
    assert bodies(tpp, "/vedsdk/certificates/revoke")[0]["Reason"] == 4


def test_refused_renewal(app, tpp):
    tpp.post(f"{BASE}/vedsdk/certificates/renew", json={"Success": False, "Error": "locked"})
    with pytest.raises(RejectedError, match="locked"):
        app.provider("venafi").submit("csr", IssueRequest("a.example", renewal_of=DN))


def test_login_problems(app, tmp_path, clock):
    with responses.RequestsMock() as mock:
        mock.post(f"{BASE}/vedauth/authorize/oauth", status=400, json={"error": "invalid_grant"})
        with pytest.raises(AuthenticationError):
            app.provider("venafi").describe(GUID)
    bare = app_for(tmp_path, clock, {**ENV, "CM_VENAFI_PASSWORD": ""})
    with pytest.raises(ConfigurationError, match="CM_VENAFI_PASSWORD"):
        bare.provider("venafi").describe(GUID)
    with pytest.raises(InputError):
        bare.provider("venafi").describe("../x")


def test_patience_is_configurable_and_generous(app, tmp_path, clock):
    assert app.settings.venafi.read_timeout_seconds == 120
    assert app.settings.venafi.operation_deadline_seconds == 600
    provider = app_for(tmp_path, clock, ENV | {"CM_VENAFI_READ_TIMEOUT_SECONDS": "300"}).provider(
        "venafi"
    )
    assert provider.settle_seconds == 900


@pytest.fixture
def slow_server():
    """A real server that answers late, scaled down from a minute to a moment."""
    hits: list[str] = []

    class Slow(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            self.answer({"access_token": "t"})

        def do_GET(self) -> None:
            hits.append(self.path)
            time.sleep(0.6 if len(hits) == 1 else 0.2)
            self.answer({"DN": DN, "CertificateDetails": {"CN": "a.example"}})

        def answer(self, body: dict) -> None:
            text = json.dumps(body).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                self.wfile.write(text)
            except BrokenPipeError:  # the client stopped waiting
                pass

        def log_message(self, *_args: object) -> None:
            """Stay quiet."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", hits
    server.shutdown()
    thread.join()
    server.server_close()


@pytest.mark.parametrize(("patience", "attempts"), [("2", 1), ("0.4", 2)])
def test_slow_answers_over_a_real_socket(tmp_path, clock, slow_server, patience, attempts):
    address, hits = slow_server
    app = app_for(
        tmp_path,
        clock,
        ENV | {"CM_VENAFI_BASE_URL": address, "CM_VENAFI_READ_TIMEOUT_SECONDS": patience},
    )
    assert app.provider("venafi").describe(GUID).common_name == "a.example"
    assert len(hits) == attempts


ERROR_STATE = "This certificate cannot be processed while it is in an error state."


def test_a_certificate_in_an_error_state_is_no_outage(app, tpp, csr_pem):
    """One broken object once stopped the renewal of all others."""
    tpp.post(
        f"{BASE}/vedsdk/certificates/retrieve",
        status=500,
        json={"Stage": 500, "Status": ERROR_STATE},
    )
    tpp.post(f"{BASE}/vedsdk/certificates/reset", json={"Success": True})
    provider = app.provider("venafi")
    for _ in range(10):
        answer = provider.poll(DN, csr_pem)
        assert (answer.state, answer.message) == ("rejected", ERROR_STATE)
    assert app.upstreams()["venafi"].breaker.state() == "closed"
    # Looking changes nothing. A stopped process could otherwise lose the rejection.
    assert not bodies(tpp, "/vedsdk/certificates/reset")
    assert provider.find(csr_pem, IssueRequest("a.example")) is None
    assert bodies(tpp, "/vedsdk/certificates/reset") == [{"CertificateDN": DN, "Restart": False}]


def test_the_error_state_counts_even_when_it_cannot_be_cleared(app, tpp, csr_pem):
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", status=500, json={"Stage": 500})
    tpp.post(f"{BASE}/vedsdk/certificates/reset", status=403)
    assert app.provider("venafi").poll(DN, csr_pem).state == "rejected"


@pytest.mark.parametrize("body", ["oops", '{"Error": "database"}'])
def test_a_plain_server_error_is_an_outage(app, tpp, csr_pem, body):
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", status=500, body=body)
    with pytest.raises(TransientError):
        app.provider("venafi").poll(DN, csr_pem)


def test_a_missing_object_is_recognised(app, tpp, csr_pem):
    tpp.post(
        f"{BASE}/vedsdk/certificates/retrieve",
        status=400,
        json={"Error": f"Certificate {DN} does not exist."},
    )
    with pytest.raises(NotFoundError):
        app.provider("venafi").poll(DN, csr_pem)


def test_a_slow_submission_never_outlasts_its_claim(app, tpp, clock):
    """The login, the queue and the retries once took longer than other processes waited."""

    def slow_login(_request):
        clock.seconds += 60
        return 200, {}, json.dumps({"access_token": "t", "expires_in": 900})

    def busy(_request):
        return 429, {"Retry-After": "530"}, ""

    tpp.replace(
        responses.CallbackResponse("POST", f"{BASE}/vedauth/authorize/oauth", callback=slow_login)
    )
    tpp.add_callback("POST", f"{BASE}/vedsdk/certificates/request", busy)
    with pytest.raises(TransientError):
        issue(app, "venafi", IssueRequest("a.example"))
    provider = app.provider("venafi")
    assert clock.seconds <= provider.submit_seconds < provider.settle_seconds
    assert len(bodies(tpp, "/vedsdk/certificates/request")) == 1


def test_an_order_is_repeated_once_the_error_state_is_cleared(app, tpp, csr_pem):
    url = f"{BASE}/vedsdk/certificates/request"
    tpp.post(url, status=400, json={"Error": "the object is in error"})
    tpp.post(url, json={"CertificateDN": DN})
    tpp.post(f"{BASE}/vedsdk/certificates/retrieve", status=500, json={"Stage": 500})
    tpp.post(f"{BASE}/vedsdk/certificates/reset", json={"Success": True})
    assert app.provider("venafi").submit(csr_pem, IssueRequest("a.example")).reference == DN
    assert len(bodies(tpp, "/vedsdk/certificates/request")) == 2


def test_the_login_is_as_patient_as_the_rest(app):
    app.provider("venafi")
    limits = {name: item.limits for name, item in app.upstreams().items()}
    assert limits["venafi-login"] == limits["venafi"]


def test_check_logs_in(app, tpp):
    tpp.get(f"{BASE}/vedauth/authorize/verify", status=401)
    with pytest.raises(AuthenticationError):
        app.provider("venafi").check()

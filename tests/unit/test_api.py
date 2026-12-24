from __future__ import annotations

import json
import threading
import time
from dataclasses import replace

import jwt
import pytest
import requests
import responses
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from prometheus_client import CollectorRegistry, generate_latest

from certmesh.api.auth import _key_source
from certmesh.api.server import create_api
from certmesh.crypto import build_csr, bundle_from_pem, generate_key
from certmesh.errors import (
    AuthenticationError,
    ConfigurationError,
    NotFoundError,
    OutcomeUnknownError,
    RejectedError,
    TransientError,
)
from certmesh.issuance import open_requests
from certmesh.models import Certificate, IssueRequest
from certmesh.renewal import issue
from tests.helpers import FakeProvider, app_for

ISSUER = "https://id.example"
ENV = {
    "CM_API_AUTH_ISSUER": ISSUER,
    "CM_API_AUTH_AUDIENCE": "certmesh",
    "CM_API_HOST": "0.0.0.0",
    "CM_API_DOCS_ENABLED": "true",
}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
DOCUMENT = {**json.loads(RSAAlgorithm.to_jwk(KEY.public_key())), "kid": "k1", "use": "sig"}
CERTIFICATE = Certificate("digicert", "arn:aws/x/7", "a.example")


@pytest.fixture
def fake(authority) -> FakeProvider:
    return FakeProvider(authority)


@pytest.fixture
def parts():
    return {
        "list_certificates": lambda _query: iter([CERTIFICATE] * 3),
        "describe": lambda _id: CERTIFICATE,
        "download": lambda _id: "PEM",
        "revoke": lambda *_args: None,
    }


@pytest.fixture
def app(tmp_path, clock, fake, parts):
    built = app_for(tmp_path, clock, ENV)
    return replace(built, provider=lambda _name: fake.provider(**parts))


@pytest.fixture
def identity():
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        mock.get(
            f"{ISSUER}/.well-known/openid-configuration",
            json={"jwks_uri": "https://keys.example/jwks"},
        )
        mock.get("https://keys.example/jwks", json={"keys": [DOCUMENT, {"kid": "x", "kty": "?"}]})
        yield mock


@pytest.fixture
def client(app, identity):
    with TestClient(create_api(app), raise_server_exceptions=False) as test_client:
        yield test_client


def token(scope: str = "certmesh.read certmesh.write certmesh.admin", key=KEY, **changes) -> dict:
    claims = {"iss": ISSUER, "aud": "certmesh", "exp": time.time() + 60, "scope": scope}
    claims = {name: item for name, item in (claims | changes).items() if item is not None}
    text = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})
    return {"Authorization": f"Bearer {text}"}


def csr_for(app, name: str = "a.example") -> str:
    return build_csr(generate_key("ec-p256"), name, (), app.settings.issuance.subject)


# -------------------------------------------------------------- authentication


def test_every_route_refuses_strangers(client):
    """Generated from the API itself, so a new route cannot be forgotten."""
    public = {"/healthz", "/readyz"}
    paths = client.get("/openapi.json").json()["paths"]
    assert len(paths) >= 7
    for path, methods in paths.items():
        for method in methods:
            address = path.replace("{provider}", "digicert").replace("{", "").replace("}", "")
            anonymous = client.request(method, address)
            garbage = client.request(method, address, headers={"Authorization": "Bearer x.y.z"})
            if path in public:
                assert anonymous.status_code == 200, path
            else:
                assert anonymous.status_code == garbage.status_code == 401, (method, path)
                assert anonymous.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "changes",
    [
        {"aud": "other"},
        {"iss": "https://evil.example"},
        {"exp": 1},
        {"exp": None},
        {"key": rsa.generate_private_key(public_exponent=65537, key_size=2048)},
    ],
)
def test_bad_tokens(client, changes):
    assert client.get("/v1/providers", headers=token(**changes)).status_code == 401


def test_unsigned_tokens(client):
    text = jwt.encode({"iss": ISSUER, "aud": "certmesh"}, None, algorithm="none")
    response = client.get("/v1/providers", headers={"Authorization": f"Bearer {text}"})
    assert response.status_code == 401


def test_scopes(client, app):
    reader = token("certmesh.read")
    assert client.get("/v1/providers", headers=reader).status_code == 200
    body = {"provider": "digicert", "csr": csr_for(app)}
    assert client.post("/v1/requests", headers=reader, json=body).status_code == 403
    revocation = {"provider": "digicert", "certificate_id": "1"}
    writer = token("certmesh.write")
    assert client.post("/v1/revocations", headers=writer, json=revocation).status_code == 403


def test_keys_survive_an_outage_of_the_identity_provider(client, identity, clock):
    assert client.get("/v1/providers", headers=token()).status_code == 200
    identity.reset()
    clock.seconds += 1000
    assert client.get("/v1/providers", headers=token()).status_code == 200
    clock.seconds += 4000
    answer = client.get("/v1/providers", headers=token())
    assert (answer.status_code, "retry-after" in answer.headers) == (503, True)


def test_a_slow_identity_provider_does_not_block_known_callers(app, clock):
    """A forged token once made every caller wait while the keys were fetched."""
    fetching, go_on = threading.Event(), threading.Event()
    answers = iter([False, True])

    def send(_method, path, **_options):
        if path.startswith("/.well-known") and next(answers):
            fetching.set()
            assert go_on.wait(10)
        answer = requests.Response()
        answer._content = json.dumps(
            {"jwks_uri": "https://keys.example/jwks", "keys": [DOCUMENT]}
        ).encode()
        return answer

    key_for = _key_source(app.settings.api.auth, send, clock.runtime())
    assert key_for("k1").key_id == "k1"
    clock.seconds += 31

    def forged():
        with pytest.raises(AuthenticationError):
            key_for("forged")

    attacker = threading.Thread(target=forged)
    attacker.start()
    try:
        assert fetching.wait(10)
        assert key_for("k1").key_id == "k1"  # answers although the refresh hangs
        with pytest.raises(AuthenticationError):
            key_for("another")
    finally:
        go_on.set()
        attacker.join(10)


def test_authentication_cannot_be_forgotten(tmp_path, clock):
    with pytest.raises(ConfigurationError, match="CM_API_AUTH_ISSUER"):
        create_api(app_for(tmp_path, clock))
    exposed = {"CM_API_AUTH_ENABLED": "false", "CM_API_HOST": "0.0.0.0"}
    with pytest.raises(ConfigurationError, match="loopback"):
        create_api(app_for(tmp_path, clock, exposed))
    for host in ("127.0.0.1", "localhost"):
        create_api(app_for(tmp_path, clock, {"CM_API_AUTH_ENABLED": "false", "CM_API_HOST": host}))


# ------------------------------------------------------------------ operations


def test_reading(client):
    base = "/v1/providers/digicert/certificates"
    listed = client.get(base, params={"limit": 2}, headers=token()).json()
    assert (len(listed["items"]), listed["truncated"]) == (2, True)
    address = f"{base}/arn:aws/x/7"
    assert client.get(address, headers=token()).json()["common_name"] == "a.example"
    assert client.get(address, params={"format": "pem"}, headers=token()).text == "PEM"
    assert client.get("/v1/providers", headers=token()).json()["digicert"]["issue"]


def test_a_request_is_answered_at_once_and_finished_in_the_background(client, app, fake, clock):
    csr = csr_for(app)
    body = {"provider": "digicert", "csr": csr}
    created = client.post("/v1/requests", headers=token(), json=body)
    assert (created.status_code, created.json()["stage"]) == (202, "pending")
    again = client.post("/v1/requests", headers=token(), json=body)
    assert again.json()["id"] == created.json()["id"]
    assert len(fake.submissions) == 1
    address = f"/v1/requests/{created.json()['id']}"
    clock.seconds += 11
    client.get(address, headers=token())
    finished = client.get(address, headers=token()).json()
    assert finished["stage"] == "issued"
    assert bundle_from_pem(finished["certificate_pem"]).common_name == "a.example"
    assert "PRIVATE" not in json.dumps(finished)


def test_a_slow_authority_is_not_asked_more_often_than_configured(client, app, fake):
    fake.polls_before_issue = 100
    body = {"provider": "digicert", "csr": csr_for(app)}
    address = (
        f"/v1/requests/{client.post('/v1/requests', headers=token(), json=body).json()['id']}"
    )
    for _ in range(10):
        client.get(address, headers=token())
    assert fake.polls == 0


def test_background_work_is_limited(app, fake, identity):
    """The surplus waits for the next question instead of taking every thread."""
    limited = app.settings.api.model_copy(update={"background_requests": 1})
    settings = app.settings.model_copy(update={"api": limited})
    started, release = threading.Event(), threading.Event()

    def wait():
        started.set()
        assert release.wait(10)

    fake.before_submit = wait
    client = TestClient(create_api(replace(app, settings=settings)))

    def post(name: str) -> dict:
        body = {"provider": "digicert", "csr": csr_for(app, name)}
        return client.post("/v1/requests", headers=token(), json=body).json()

    first = threading.Thread(target=post, args=("a.example",))
    first.start()
    assert started.wait(10)
    waiting = post("b.example")
    assert client.get("/healthz").status_code == 200
    release.set()
    first.join()
    assert len(fake.submissions) == 1
    client.get(f"/v1/requests/{waiting['id']}", headers=token())
    assert len(fake.submissions) == 2


@pytest.mark.parametrize("error", [RejectedError("no"), TransientError("x", not_processed=True)])
def test_refused_requests_are_explained_and_can_be_repeated(client, app, fake, error):
    def refuse():
        raise error

    fake.before_submit = refuse
    body = {"provider": "digicert", "csr": csr_for(app)}
    address = (
        f"/v1/requests/{client.post('/v1/requests', headers=token(), json=body).json()['id']}"
    )
    shown = client.get(address, headers=token()).json()
    assert (shown["stage"], str(error) in shown["message"]) == ("rejected", True)
    fake.before_submit = lambda: None
    client.post("/v1/requests", headers=token(), json=body)


def test_a_refused_request_never_disappears(client, app, fake):
    """Not even for the moment between two writes."""
    store = app.store()

    def vanish(_key):
        raise AssertionError("the record was deleted")

    def refuse():
        raise RejectedError("no")

    fake.before_submit = refuse
    watched = replace(app, store=lambda: replace(store, delete=vanish))
    with TestClient(create_api(watched)) as other:
        body = {"provider": "digicert", "csr": csr_for(app)}
        assert other.post("/v1/requests", headers=token(), json=body).status_code == 202
    assert [item.stage for item in open_requests(store, "requests")] == ["rejected"]


def test_a_lost_answer_keeps_the_request_open(client, app, fake):
    def lose():
        raise OutcomeUnknownError("timeout")

    fake.after_submit = lose
    body = {"provider": "digicert", "csr": csr_for(app)}
    client.post("/v1/requests", headers=token(), json=body)
    assert [item.stage for item in open_requests(app.store(), "requests")] == ["pending"]


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (NotFoundError("x"), 404),
        (TransientError("secret-host"), 503),
        (AuthenticationError("secret-host", code="403"), 502),
        (ConfigurationError("secret-host"), 500),
        (RejectedError("reason"), 422),
        (ValueError("secret-host"), 500),
    ],
)
def test_problems(client, parts, error, status):
    def fail(_id):
        raise error

    parts["describe"] = fail
    response = client.get("/v1/providers/digicert/certificates/7", headers=token())
    assert response.status_code == status
    assert "secret-host" not in response.text


@pytest.mark.parametrize(
    "body", [{}, {"provider": "digicert", "csr": "junk"}, {"provider": "x", "csr": "", "y": 1}]
)
def test_malformed_requests(client, body):
    response = client.post("/v1/requests", headers=token(), json=body)
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"


@pytest.mark.parametrize("identifier", ["short", "a" * 64])
def test_unknown_requests(client, identifier):
    assert client.get(f"/v1/requests/{identifier}", headers=token()).status_code == 404


def test_unsupported(client, parts):
    parts["revoke"] = None
    body = {"provider": "digicert", "certificate_id": "1"}
    assert client.post("/v1/revocations", headers=token(), json=body).status_code == 422


def test_control_characters_are_refused(client):
    body = {"provider": "digicert", "certificate_id": "1\n2"}
    assert client.post("/v1/revocations", headers=token(), json=body).status_code == 422


def test_revocation(client, caplog):
    caplog.set_level("INFO", "certmesh.audit")
    body = {"provider": "digicert", "certificate_id": "1", "reason": "superseded"}
    headers = token(sub="u-1", email="ann@example.com")
    assert client.post("/v1/revocations", headers=headers, json=body).status_code == 204
    [event] = [item for item in caplog.records if item.name == "certmesh.audit"]
    assert (event.event, event.source) == ("certificate_revoked", "api")
    assert (event.user, event.user_name) == ("u-1", "ann@example.com")


# -------------------------------------------------------------------- renewals


def finished(client, identifier: str) -> dict:
    for _ in range(200):
        body = client.get(f"/v1/renewals/{identifier}", headers=token()).json()
        if body["state"] != "running":
            return body
        time.sleep(0.02)
    raise AssertionError(body)


def test_a_renewal_run(client, app, fake):
    issue(app, "digicert", IssueRequest("a.example"))
    headers = {**token(sub="u-1", preferred_username="ann"), "Idempotency-Key": "k1"}
    order = {"names": ["A.example"], "force": True}
    answer = client.post("/v1/renewals", headers=headers, json=order)
    assert answer.status_code == 202
    done = finished(client, answer.json()["id"])
    assert (done["state"], done["counts"]) == ("finished", {"renewed": 1})
    assert (done["source"], done["user_name"]) == ("api", "ann")
    again = client.post("/v1/renewals", headers=headers, json=order)
    assert again.json() == done
    assert len(fake.submissions) == 2
    other = client.post("/v1/renewals", headers=headers, json={})
    assert other.status_code == 409
    somebody = {**token(sub="u-2"), "Idempotency-Key": "k1"}
    theirs = client.post("/v1/renewals", headers=somebody, json={"dry_run": True}).json()
    assert theirs["id"] != done["id"]
    finished(client, theirs["id"])
    found = client.get("/v1/renewals?name=a.example&limit=1", headers=token()).json()["items"]
    assert [item["id"] for item in found] == [done["id"]]
    [managed] = client.get("/v1/managed", headers=token()).json()["items"]
    assert managed["name"] == "a.example"
    assert managed["renew_from"] < managed["not_after"]


def test_renewals_need_the_write_scope(client):
    reader = token("certmesh.read")
    assert client.post("/v1/renewals", headers=reader, json={}).status_code == 403
    assert client.get("/v1/renewals", headers=reader).status_code == 200


@pytest.mark.parametrize(
    "body", [{"force": True}, {"providers": ["venafi"]}, {"providers": ["x"]}, {"names": [""]}]
)
def test_renewals_that_make_no_sense(client, body):
    assert client.post("/v1/renewals", headers=token(), json=body).status_code == 422


@pytest.mark.parametrize("identifier", ["x", "a" * 32, "..%2Flease%2Frenew"])
def test_unknown_renewals(client, identifier):
    assert client.get(f"/v1/renewals/{identifier}", headers=token()).status_code == 404


# ---------------------------------------------------------------- housekeeping


def test_large_bodies_are_refused_without_a_declared_length(client):
    def chunks():
        for _ in range(100):
            yield b"x" * 1000

    assert client.post("/v1/requests", headers=token(), content=chunks()).status_code == 413


def test_readiness_follows_the_store(app, identity, clock):
    healthy = True

    def check():
        if not healthy:
            raise TransientError("down")

    watched = replace(app, store=lambda: replace(app.store(), check=check))
    client = TestClient(create_api(watched))
    assert client.get("/readyz").status_code == 200
    healthy = False
    assert client.get("/readyz").status_code == 200
    clock.seconds += 31
    assert client.get("/readyz").status_code == 503
    assert client.get("/healthz").status_code == 200


def test_metrics_use_route_names(app, identity):
    registry = CollectorRegistry()
    client = TestClient(create_api(app, registry))
    client.get("/v1/providers/digicert/certificates/7", headers=token())
    client.get("/nowhere/7")
    text = generate_latest(registry).decode()
    assert 'route="/v1/providers/{provider}/certificates/{certificate_id:path}"' in text
    assert 'route="unmatched"' in text
    assert "certmesh_circuit_breaker_state" in text


def test_request_identifiers(client):
    assert (
        client.get("/healthz", headers={"X-Request-ID": "abcd-1234"}).headers["x-request-id"]
        == "abcd-1234"
    )
    assert (
        len(client.get("/healthz", headers={"X-Request-ID": "bad id"}).headers["x-request-id"])
        == 32
    )


def test_waiting_callers_leave_room_for_the_others(app, identity, parts):
    """A hanging authority once took every thread, the readiness probe included."""
    limited = app.settings.api.model_copy(update={"direct_requests": 1})
    settings = app.settings.model_copy(update={"api": limited})
    started, release = threading.Event(), threading.Event()

    def hang(_id):
        started.set()
        assert release.wait(10)
        return CERTIFICATE

    parts["describe"] = hang
    client = TestClient(create_api(replace(app, settings=settings)))
    address = "/v1/providers/digicert/certificates/7"
    first = threading.Thread(target=client.get, args=(address,), kwargs={"headers": token()})
    first.start()
    try:
        assert started.wait(10)
        second = client.get(address, headers=token())
        assert (second.status_code, "retry-after" in second.headers) == (503, True)
        assert client.get("/readyz").status_code == 200
    finally:
        release.set()
        first.join()


def test_an_unreachable_identity_provider_is_no_refusal(app):
    """A client gives up its request after a refusal, so 401 must mean the token."""
    with responses.RequestsMock() as mock:
        mock.get(f"{ISSUER}/.well-known/openid-configuration", status=503)
        client = TestClient(create_api(app), raise_server_exceptions=False)
        assert client.get("/v1/providers", headers=token()).status_code == 503


def test_invented_methods_create_no_metrics(app, identity):
    registry = CollectorRegistry()
    client = TestClient(create_api(app, registry))
    for number in range(5):
        client.request(f"EVIL{number}", "/healthz")
    text = generate_latest(registry).decode()
    assert ("EVIL" in text, 'method="other"' in text) == (False, True)


def test_a_provider_that_is_not_enabled(client, app):
    body = {"provider": "venafi", "csr": csr_for(app)}
    answer = client.post("/v1/requests", headers=token(), json=body)
    assert (answer.status_code, "not enabled" in answer.json()["title"]) == (422, True)

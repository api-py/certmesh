from __future__ import annotations

import logging

import pytest
import requests
import responses
from urllib3.exceptions import ConnectTimeoutError, MaxRetryError, NewConnectionError

from certmesh.errors import (
    AuthenticationError,
    ConfigurationError,
    NotFoundError,
    OutcomeUnknownError,
    RejectedError,
    TransientError,
)
from certmesh.resilience import make_upstream
from certmesh.transport import (
    cached_credentials,
    json_object,
    make_send,
    static_credentials,
    verify_option,
)
from tests.helpers import Clock, settings_for

URL = "https://ca.example/api"


@pytest.fixture
def make(tmp_path, clock: Clock):
    settings = settings_for(tmp_path)

    def build(**options):
        upstream = make_upstream("ca", settings.resilience, clock.runtime())
        return make_send(requests.Session(), upstream, URL, settings.http, **options)

    return build


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
@responses.activate
def test_reads_survive_transient_answers(make, status: int):
    responses.get(f"{URL}/x", status=status)
    responses.get(f"{URL}/x", json={"ok": True})
    assert json_object(make()("GET", "/x")) == {"ok": True}
    assert len(responses.calls) == 2


@pytest.mark.parametrize(
    "error",
    [
        requests.ReadTimeout("slow"),
        requests.ConnectionError("reset"),
        requests.ConnectTimeout("x"),
    ],
)
@responses.activate
def test_reads_survive_network_faults(make, error: Exception):
    responses.get(f"{URL}/x", body=error)
    responses.get(f"{URL}/x", json={})
    make()("GET", "/x")
    assert len(responses.calls) == 2


@pytest.mark.parametrize(
    "fault", [requests.ReadTimeout("slow"), requests.ConnectionError("reset")]
)
@responses.activate
def test_an_order_is_sent_once_when_the_answer_is_lost(make, fault: Exception):
    responses.post(f"{URL}/order", body=fault)
    with pytest.raises(OutcomeUnknownError):
        make()("POST", "/order", json={})
    assert len(responses.calls) == 1


@pytest.mark.parametrize("status", [500, 502, 503, 504])
@responses.activate
def test_an_order_is_sent_once_on_server_errors(make, status: int):
    responses.post(f"{URL}/order", status=status)
    with pytest.raises(OutcomeUnknownError):
        make()("POST", "/order")
    assert len(responses.calls) == 1


@pytest.mark.parametrize("cause", [ConnectTimeoutError("t"), NewConnectionError(None, "refused")])
@responses.activate
def test_an_order_is_repeated_when_no_connection_was_made(make, cause: Exception):
    fault = requests.ConnectionError(MaxRetryError(None, "/order", cause))
    responses.post(f"{URL}/order", body=fault)
    responses.post(f"{URL}/order", json={"id": 1})
    assert json_object(make()("POST", "/order")) == {"id": 1}


@responses.activate
def test_rate_limits_are_honoured(make, clock: Clock):
    responses.post(f"{URL}/order", status=429, headers={"Retry-After": "20"})
    responses.post(f"{URL}/order", json={})
    make()("POST", "/order")
    assert clock.pauses == [20.0]


@responses.activate
def test_retry_after_as_a_date(make, clock: Clock):
    responses.get(f"{URL}/x", status=503, headers={"Retry-After": "Tue, 01 Dec 2026 12:00:30 GMT"})
    responses.get(f"{URL}/x", json={})
    make()("GET", "/x")
    assert clock.pauses == [30.0]


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (400, RejectedError),
        (401, AuthenticationError),
        (403, AuthenticationError),
        (404, NotFoundError),
        (409, RejectedError),
        (302, RejectedError),
    ],
)
@responses.activate
def test_final_answers_are_not_retried(make, status: int, kind: type[Exception]):
    responses.get(f"{URL}/x", status=status, body="because")
    with pytest.raises(kind, match="because"):
        make()("GET", "/x")
    assert len(responses.calls) == 1


@responses.activate
def test_an_expired_token_is_renewed_once(make, clock: Clock):
    tokens = iter(["old", "new"])
    credentials = cached_credentials(
        lambda: ({"Authorization": f"Bearer {next(tokens)}"}, 3600.0), clock.runtime().monotonic
    )
    responses.get(f"{URL}/x", status=401)
    responses.get(f"{URL}/x", json={})
    make(credentials=credentials)("GET", "/x")
    assert [call.request.headers["Authorization"] for call in responses.calls] == [
        "Bearer old",
        "Bearer new",
    ]


def test_credentials_are_reused_until_they_expire(clock: Clock):
    logins = []

    def login():
        logins.append(1)
        return {}, 100.0

    credentials = cached_credentials(login, clock.runtime().monotonic)
    credentials.headers()
    clock.seconds = 80
    credentials.headers()
    assert len(logins) == 1
    clock.seconds = 95
    credentials.headers()
    assert len(logins) == 2


@responses.activate
def test_static_credentials_are_not_tried_twice(make):
    responses.get(f"{URL}/x", status=401)
    with pytest.raises(AuthenticationError):
        make(credentials=static_credentials({"X-Key": "k"}))("GET", "/x")
    assert len(responses.calls) == 1


@responses.activate
def test_secrets_in_answers_are_not_repeated(make, caplog: pytest.LogCaptureFixture):
    responses.get(f"{URL}/x", status=400, body='{"password": "hunter2", "m": "Bearer abc.def"}')
    with caplog.at_level(logging.DEBUG), pytest.raises(RejectedError) as caught:
        make()("GET", "/x")
    assert "hunter2" not in str(caught.value) + caplog.text
    assert "abc.def" not in str(caught.value)


@responses.activate
def test_tls_failures_point_to_the_ca_bundle(make):
    responses.get(f"{URL}/x", body=requests.exceptions.SSLError("bad"))
    with pytest.raises(ConfigurationError, match="CA bundle"):
        make()("GET", "/x")


def test_credentials_never_leave_the_upstream(make):
    with pytest.raises(RejectedError, match="another host"):
        make()("GET", "https://elsewhere.example/x")


@pytest.mark.parametrize("body", ["<html>", "[1]"])
@responses.activate
def test_malformed_answers_are_transient(make, body: str):
    responses.get(f"{URL}/x", body=body)
    with pytest.raises(TransientError):
        json_object(make()("GET", "/x"))


def test_address_needs_a_scheme(tmp_path, clock: Clock):
    settings = settings_for(tmp_path)
    upstream = make_upstream("ca", settings.resilience, clock.runtime())
    with pytest.raises(ConfigurationError):
        make_send(requests.Session(), upstream, "ca.example", settings.http)


def test_verify_option():
    assert verify_option(True, "") is True
    assert verify_option(True, "/ca.pem") == "/ca.pem"
    assert verify_option(False, "/ca.pem") is False

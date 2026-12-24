from __future__ import annotations

import gzip
import logging
import socket
import ssl
import threading
import time
from contextlib import suppress

import pytest
import requests
import responses
from urllib3.exceptions import ConnectTimeoutError, MaxRetryError, NewConnectionError, SSLError

from certmesh.errors import (
    AuthenticationError,
    CertmeshError,
    ConfigurationError,
    NotFoundError,
    NotSentError,
    OutcomeUnknownError,
    RejectedError,
    TransientError,
)
from certmesh.resilience import make_upstream, system_runtime, time_limit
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
    refused = MaxRetryError(None, "/x", SSLError(ssl.SSLCertVerificationError("self signed")))
    responses.get(f"{URL}/x", body=requests.exceptions.SSLError(refused))
    with pytest.raises(ConfigurationError, match="CA bundle"):
        make()("GET", "/x")


@responses.activate
def test_a_broken_tls_stream_leaves_the_outcome_open(make):
    """The order may have arrived, so nobody may conclude that it was refused."""
    broken = MaxRetryError(None, "/x", SSLError(ssl.SSLError("bad record mac")))
    responses.post(f"{URL}/x", body=requests.exceptions.SSLError(broken))
    with pytest.raises(OutcomeUnknownError):
        make()("POST", "/x")
    assert len(responses.calls) == 1


@responses.activate
def test_a_missing_ca_bundle_is_a_configuration_error(make):
    responses.get(f"{URL}/x", body=OSError("no such bundle"))
    with pytest.raises(ConfigurationError, match="no such bundle"):
        make()("GET", "/x")


@responses.activate
def test_an_order_is_not_sent_when_its_answer_could_not_be_awaited(make, clock: Clock):
    with time_limit(clock.seconds + 5), pytest.raises(NotSentError):
        make()("POST", "/x")
    assert not responses.calls


def serve(pieces: list[bytes], pause: float) -> tuple[socket.socket, str]:
    """Answer one request with these pieces."""
    server = socket.create_server(("127.0.0.1", 0))

    def answer() -> None:
        connection, _ = server.accept()
        with connection, suppress(OSError):
            connection.recv(65_536)
            for piece in pieces:
                connection.sendall(piece)
                time.sleep(pause)

    threading.Thread(target=answer, daemon=True).start()
    return server, f"http://127.0.0.1:{server.getsockname()[1]}"


def real_send(tmp_path, address: str, deadline: float):
    settings = settings_for(tmp_path)
    limits = settings.resilience.model_copy(
        update={"operation_deadline_seconds": deadline, "max_attempts": 1}
    )
    session = requests.Session()
    session.trust_env = False
    return make_send(
        session, make_upstream("ca", limits, system_runtime()), address, settings.http
    )


def test_a_trickling_answer_is_cut_off(tmp_path):
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"
    server, address = serve([head, *[b"x"] * 1000], 0.02)
    with server:
        began = time.monotonic()
        with pytest.raises(TransientError, match="too long|ReadTimeout|broke off"):
            real_send(tmp_path, address, 0.4)("GET", "/")
        assert time.monotonic() - began < 5


@pytest.mark.parametrize(
    ("head", "body"),
    [
        (b"Content-Length: 11", [b"hello ", b"world"]),
        (b"Transfer-Encoding: chunked", [b"6\r\nhello \r\n", b"5\r\nworld\r\n0\r\n\r\n"]),
        (b"Connection: close", [b"hello ", b"world"]),
        (b"Content-Encoding: gzip\r\nConnection: close", [gzip.compress(b"hello world")]),
    ],
)
def test_answers_arrive_whole(tmp_path, head: bytes, body: list[bytes]):
    server, address = serve([b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n", *body], 0.01)
    with server:
        assert real_send(tmp_path, address, 10)("GET", "/").text == "hello world"


def test_a_shortened_answer_is_noticed(tmp_path):
    server, address = serve([b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello"], 0)
    with server, pytest.raises(OutcomeUnknownError, match="broke off"):
        real_send(tmp_path, address, 10)("POST", "/")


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


@pytest.mark.parametrize("status", [401, 403, 404, 409, 422, 429])
def test_a_refusal_admits_that_an_earlier_attempt_was_unclear(make, status: int):
    send = make()
    with responses.RequestsMock() as mock:
        mock.get(f"{URL}/x", body=requests.ReadTimeout())
        mock.get(f"{URL}/x", status=status)
        with pytest.raises(CertmeshError) as caught:
            send("GET", "/x")
    assert caught.value.unclear


def test_an_answer_that_would_fill_the_memory_is_refused(tmp_path):
    packed = gzip.compress(b"0" * 40_000_000)
    head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n"
    listener, address = serve([head % len(packed), packed], 0)
    with listener, pytest.raises(TransientError, match="larger than"):
        real_send(tmp_path, address, 5)("GET", "/x")

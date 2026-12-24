"""Challenges. The protocol itself is tested against Pebble in the integration tests."""

from __future__ import annotations

import os
import stat

import pytest

from certmesh.errors import DeliveryError, RejectedError
from certmesh.providers.acme import http_challenge


def test_the_web_server_can_read_the_proof(tmp_path):
    """Directories for the owner only once made the proof unreachable."""
    before = os.umask(0o077)
    try:
        http_challenge(str(tmp_path)).publish("a.example", "token", "proof")
    finally:
        os.umask(before)
    folder = tmp_path / ".well-known" / "acme-challenge"
    modes = [stat.S_IMODE(p.stat().st_mode) for p in (folder.parent, folder, folder / "token")]
    assert modes == [0o755, 0o755, 0o644]


def test_disk_errors_are_reported_as_such(tmp_path):
    challenge = http_challenge(str(tmp_path))
    (tmp_path / ".well-known" / "acme-challenge" / "token").mkdir(parents=True)
    with pytest.raises(DeliveryError, match="cannot write"):
        challenge.publish("a.example", "token", "proof")
    with pytest.raises(DeliveryError, match="cannot remove"):
        challenge.remove("a.example", "token", "proof")


def test_a_token_cannot_leave_the_folder(tmp_path):
    with pytest.raises(RejectedError):
        http_challenge(str(tmp_path)).publish("a.example", "../x", "proof")
    assert not list(tmp_path.iterdir())

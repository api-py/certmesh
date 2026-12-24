"""Reach a certmesh API inside a Kubernetes cluster through ``kubectl``."""

from __future__ import annotations

import queue
import re
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import IO

from certmesh.errors import ConfigurationError, TransientError

ADDRESS = re.compile(
    r"k8s://(?P<namespace>[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)"
    r"/(?P<service>[a-z]([a-z0-9-]{0,61}[a-z0-9])?):(?P<port>\d{1,5})"
)
LISTENING = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+)")
STOP_SECONDS = 5.0


@contextmanager
def forwarded(address: str, timeout_seconds: float) -> Iterator[str]:
    """Forward a local port chosen by ``kubectl`` and yield the local address."""
    match = ADDRESS.fullmatch(address)
    if match is None:
        raise ConfigurationError(f"{address!r} is not k8s://namespace/service:port")
    command = [
        "kubectl",
        "port-forward",
        "--address=127.0.0.1",
        f"--namespace={match['namespace']}",
        f"service/{match['service']}",
        f":{match['port']}",
    ]
    try:
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
    except FileNotFoundError as exc:
        raise ConfigurationError("kubectl is not installed") from exc
    assert process.stdout is not None
    lines: queue.Queue[str | None] = queue.Queue()
    reader = threading.Thread(target=_pump, args=(process.stdout, lines), daemon=True)
    reader.start()
    try:
        yield f"http://127.0.0.1:{_local_port(lines, timeout_seconds)}"
    finally:
        process.terminate()
        try:
            process.wait(STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        reader.join(STOP_SECONDS)
        process.stdout.close()


def _pump(output: IO[str], lines: queue.Queue[str | None]) -> None:
    """Keep reading for as long as the child lives, or it would block."""
    for line in output:
        lines.put(line)
    lines.put(None)


def _local_port(lines: queue.Queue[str | None], timeout_seconds: float) -> str:
    seen: list[str] = []
    while True:
        try:
            line = lines.get(timeout=timeout_seconds)
        except queue.Empty:
            raise TransientError("kubectl port-forward did not start in time") from None
        if line is None:
            raise TransientError(f"kubectl port-forward ended: {' '.join(seen).strip()}")
        found = LISTENING.search(line)
        if found:
            return found[1]
        seen.append(line.strip())

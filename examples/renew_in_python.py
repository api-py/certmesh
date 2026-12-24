"""Run certmesh inside your own Python program, for example in an ECS task.

The program decides what happens before and after. certmesh keeps its guarantees:
retries, one order per request, atomic delivery and a lease against parallel runs.

    CM_CONFIG_FILE=certmesh.yaml python renew_in_python.py api.example.com www.example.com
"""

from __future__ import annotations

import logging
import signal
import sys
from collections.abc import Sequence
from typing import NoReturn

from certmesh import (
    App,
    CertmeshError,
    IssueRequest,
    Report,
    inventory,
    issue,
    load_settings,
    open_app,
    renew,
)

logger = logging.getLogger("example")


def ensure(app: App, provider: str, names: Sequence[str]) -> tuple[Report, bool]:
    """Issue what is missing, then renew what is due. One refusal never stops the rest."""
    known = {item.common_name for item in inventory(app.store())}
    complete = True
    for name in names:
        if name in known:
            continue
        try:
            issue(app, provider, IssueRequest(name))
        except CertmeshError:
            logger.exception("%s was not issued", name)
            complete = False
    return renew(app), complete


def stop(_signal: int, _frame: object) -> NoReturn:
    """Unwind on SIGTERM, so that the lease is released before the container ends."""
    raise SystemExit(128 + signal.SIGTERM)


def main(names: Sequence[str]) -> int:
    """Return a non zero code when anything failed, so that the scheduler notices."""
    logging.basicConfig(level=logging.INFO)
    signal.signal(signal.SIGTERM, stop)
    app = open_app(load_settings())
    try:
        report, complete = ensure(app, app.settings.providers.enabled[0], names)
    except CertmeshError:
        logger.exception("run failed")
        return 1
    for item in report.items:
        logger.info("%s: %s %s", item.name, item.outcome, item.message)
    return 0 if complete and report.successful else 7


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

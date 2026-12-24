"""certmesh issues, delivers, renews and revokes TLS certificates.

Embedding it takes three lines::

    from certmesh import IssueRequest, issue, open_app

    app = open_app()
    issued = issue(app, "vault-pki", IssueRequest("api.example.com"))
"""

from __future__ import annotations

from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from certmesh.app import App, open_app
    from certmesh.config import Settings, load_settings
    from certmesh.errors import CertmeshError
    from certmesh.models import Bundle, Certificate, CertificateQuery, IssueRequest
    from certmesh.renewal import inventory, issue, renew
    from certmesh.report import Report

try:
    __version__ = version("certmesh")
except PackageNotFoundError:  # running from a source tree that is not installed
    __version__ = "0.0.0"

__all__ = [
    "App",
    "Bundle",
    "Certificate",
    "CertificateQuery",
    "CertmeshError",
    "IssueRequest",
    "Report",
    "Settings",
    "__version__",
    "inventory",
    "issue",
    "load_settings",
    "open_app",
    "renew",
]

_HOME = {
    "App": "app",
    "open_app": "app",
    "Settings": "config",
    "load_settings": "config",
    "CertmeshError": "errors",
    "Bundle": "models",
    "Certificate": "models",
    "CertificateQuery": "models",
    "IssueRequest": "models",
    "Report": "report",
    "inventory": "renewal",
    "issue": "renewal",
    "renew": "renewal",
}


def __getattr__(name: str) -> Any:
    """Load the public names on first use (PEP 562)."""
    if name not in _HOME:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(f"certmesh.{_HOME[name]}"), name)

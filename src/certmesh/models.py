"""Plain data shared by every provider, the command line, the API and the MCP server."""

from __future__ import annotations

import math
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

SubmissionState = Literal["pending", "issued", "rejected"]
RevocationReason = Literal[
    "unspecified",
    "key_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
]


@dataclass(frozen=True, slots=True)
class Certificate:
    """What a provider knows about one certificate.

    ``reference`` is what the provider wants to see when it is renewed.
    """

    provider: str
    id: str
    common_name: str
    reference: str = ""
    sans: tuple[str, ...] = ()
    serial: str = ""
    status: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    attributes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CertificateQuery:
    """Filter for listings."""

    common_name: str = ""
    status: str = ""


@dataclass(frozen=True, slots=True)
class IssueRequest:
    """A certificate somebody wants. ``name`` defaults to the common name."""

    common_name: str
    sans: tuple[str, ...] = ()
    name: str = ""
    renewal_of: str = ""
    requested_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class Submission:
    """Where a request stands at the provider.

    ``renewal_reference`` is set when a later renewal needs something else than
    ``reference``.
    """

    reference: str
    state: SubmissionState
    certificate_id: str = ""
    pem: str = ""
    message: str = ""
    renewal_reference: str = ""


@dataclass(frozen=True, slots=True)
class Bundle:
    """A verified certificate, its chain and, when certmesh made it, its key."""

    certificate_pem: str
    chain_pem: str
    common_name: str
    sans: tuple[str, ...]
    serial: str
    not_before: datetime
    not_after: datetime
    private_key_pem: str = field(default="", repr=False)


@dataclass(frozen=True, slots=True)
class Provider:
    """The operations of one certificate authority. ``None`` means unsupported.

    ``submit`` is called at most once per request. ``find`` looks up a request
    whose outcome is unclear by its CSR. ``repeatable`` marks authorities where
    a second identical request costs nothing. ``submit_seconds`` bounds a
    submission with everything it needs, such as a login. After the longer
    ``settle_seconds`` it is certainly over and its outcome can be looked up.
    ``check`` raises when the settings or the credentials cannot work.
    """

    name: str
    list_certificates: Callable[[CertificateQuery], Iterator[Certificate]] | None = None
    describe: Callable[[str], Certificate] | None = None
    submit: Callable[[str, IssueRequest], Submission] | None = None
    poll: Callable[[str, str], Submission] | None = None
    find: Callable[[str, IssueRequest], str | None] | None = None
    download: Callable[[str], str] | None = None
    revoke: Callable[[str, RevocationReason, str], None] | None = None
    check: Callable[[], None] | None = None
    repeatable: bool = False
    submit_seconds: float = math.inf
    settle_seconds: float = 0.0

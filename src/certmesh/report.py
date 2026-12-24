"""What a renewal run found and did."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

Outcome = Literal["renewed", "exported", "due", "valid", "pending", "deferred", "failed"]


@dataclass(frozen=True, slots=True)
class ReportItem:
    """What happened to one certificate."""

    name: str
    provider: str
    outcome: Outcome
    not_after: datetime | None = None
    message: str = ""


@dataclass(frozen=True, slots=True)
class Report:
    """The result of a run. ``providers`` is empty when the run was for all of them."""

    started_at: datetime
    finished_at: datetime
    items: tuple[ReportItem, ...]
    providers: tuple[str, ...] = ()
    run: str = ""

    def count(self, outcome: Outcome) -> int:
        """Number of certificates with this outcome."""
        return sum(item.outcome == outcome for item in self.items)

    @property
    def successful(self) -> bool:
        """False while any certificate has a problem, also one that waits for its next attempt."""
        return not self.count("failed") and not self.count("deferred")

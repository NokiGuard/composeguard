from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    service: str | None = None


@dataclass(frozen=True, slots=True)
class Analysis:
    """Findings, plus notes about parts of the file that were not checked."""

    findings: list[Finding]
    notes: list[str]


# A check inspects one service dict and returns zero or more findings.
CheckFn = Callable[[str, dict[str, Any]], list[Finding]]

# A project check inspects the whole document, for rules that need to relate
# services to top-level sections such as `volumes:`.
ProjectCheckFn = Callable[[dict[str, Any]], list[Finding]]

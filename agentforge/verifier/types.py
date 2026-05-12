"""Verifier result dataclasses.

Lives in its own module so `agentforge.verifier.checks` can import
`CheckResult` without pulling in the driver (which imports `checks`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CheckResult:
    """One V-check's outcome.

    `detail` is a free-form per-check evidence dict. The driver feeds it
    back to the Documentor as critique input under Block + Repair, so
    keep the keys human-readable.
    """

    check_id: str
    passed: bool
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VerifierResult:
    """Aggregate of one checkpoint's V-checks."""

    passed: bool
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def failed_check_ids(self) -> list[str]:
        return [c.check_id for c in self.checks if not c.passed]

    @property
    def failed_checks(self) -> list[CheckResult]:
        return [c for c in self.checks if not c.passed]


__all__ = ["CheckResult", "VerifierResult"]

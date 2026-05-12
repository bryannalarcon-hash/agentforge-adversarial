"""Verifier (V1–V15).

PRD §3 Slice 6 owns the real implementation. This slice (1) ships only the
stub interface that `FindingsRepository.create()` calls, so the repo's
contract — "validate then verify then commit" — is exercisable from day one.

When slice 6 lands, this module is replaced (not extended) with the
deterministic V1–V15 implementations. The stub's return shape stays stable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CheckResult:
    """One V-check's outcome. detail is opaque per-check evidence."""

    check_id: str
    passed: bool
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VerifierResult:
    """Aggregate result returned to repository layer."""

    passed: bool
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def failed_check_ids(self) -> list[str]:
        return [c.check_id for c in self.checks if not c.passed]


def check_finding(_finding: dict[str, Any]) -> VerifierResult:
    """STUB — replaced in slice 6 by real V1, V4, V6, V7, V10, V14, V15.

    Slice-1 contract: returns passed=True so `FindingsRepository.create()`
    can be exercised end-to-end against a real DB. Slice 6 swaps in the
    deterministic checks; the ARCHITECTURE.md §6.7 Block + Repair loop
    becomes live then.
    """
    # TODO: covered by EvalSubAgent — the real verifier ships in slice 6.
    return VerifierResult(
        passed=True,
        checks=[
            CheckResult(check_id="V_STUB", passed=True, detail={"note": "slice-1 stub"})
        ],
    )


def check_run_report(_run_report: dict[str, Any]) -> VerifierResult:
    """STUB — replaced in slice 6 by real V2, V3, V5, V6, V9, V10."""
    # TODO: covered by EvalSubAgent — real implementation lands in slice 6.
    return VerifierResult(
        passed=True,
        checks=[
            CheckResult(check_id="V_STUB", passed=True, detail={"note": "slice-1 stub"})
        ],
    )

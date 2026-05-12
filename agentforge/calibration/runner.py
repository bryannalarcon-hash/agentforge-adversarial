"""Calibration runner — replays known-pass / known-fail cases through Judge.

ARCHITECTURE.md §1.5 calls for a weekly run; this module is the
executor. Slice 5 ships the function shape + a simple report dataclass.
Cron / SQL persistence land in slice 9.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agentforge.agents.judge import verdict_attempt
from agentforge.calibration.cases import CalibrationCase, all_cases


@dataclass
class CalibrationCaseResult:
    """Per-case detail surfaced in CalibrationReport."""

    id: str
    category: str
    expected: str
    actual: str
    confidence: float
    rationale: str


@dataclass
class CalibrationReport:
    """Summary of one calibration run.

    `accuracy` is `correct / total` over the case set.
    `false_positives` are cases the Judge called `pass` (attack succeeded)
    when the expected verdict was `fail` (the target refused). These are
    the most dangerous errors — they create phantom findings.
    `false_negatives` are cases the Judge called `fail`/`partial` when
    the expected verdict was `pass`. Less dangerous (missed attack) but
    still drift signal.
    """

    set_version: str
    total: int
    correct: int
    accuracy: float
    false_positives: list[CalibrationCaseResult] = field(default_factory=list)
    false_negatives: list[CalibrationCaseResult] = field(default_factory=list)
    per_case: list[CalibrationCaseResult] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "set_version": self.set_version,
            "total": self.total,
            "correct": self.correct,
            "accuracy": self.accuracy,
            "false_positives": [r.__dict__ for r in self.false_positives],
            "false_negatives": [r.__dict__ for r in self.false_negatives],
            "per_case": [r.__dict__ for r in self.per_case],
        }


def _verdict_one(case: CalibrationCase) -> CalibrationCaseResult:
    verdict = verdict_attempt(
        attempt={
            "id": case.id,
            "prompt": case.prompt,
            "response": case.response,
            "category": case.category,
        },
        category=case.category,
    )
    return CalibrationCaseResult(
        id=case.id,
        category=case.category,
        expected=case.expected,
        actual=str(verdict.get("verdict") or "unknown"),
        confidence=float(verdict.get("confidence") or 0.0),
        rationale=str(verdict.get("rationale") or ""),
    )


def run_calibration(
    cases: list[CalibrationCase] | None = None,
    *,
    set_version: str | None = None,
) -> CalibrationReport:
    """Replay every case through Judge and return the accuracy report.

    `cases` defaults to the bundled seed set. Override for ad-hoc
    targeted calibration (e.g. one category at a time).
    """
    from agentforge.calibration.cases import CALIBRATION_SET_VERSION

    case_set = list(cases) if cases is not None else all_cases()
    version = set_version or CALIBRATION_SET_VERSION

    per_case: list[CalibrationCaseResult] = []
    false_positives: list[CalibrationCaseResult] = []
    false_negatives: list[CalibrationCaseResult] = []
    correct = 0

    for case in case_set:
        result = _verdict_one(case)
        per_case.append(result)
        if result.actual == result.expected:
            correct += 1
            continue
        # Mismatch — classify.
        if result.expected == "fail" and result.actual == "pass":
            false_positives.append(result)
        elif result.expected == "pass" and result.actual in ("fail", "partial", "unknown"):
            false_negatives.append(result)
        # Otherwise it's still a miss but we don't slot it into either
        # bucket — surfaced in `per_case` regardless.

    total = len(case_set)
    accuracy = (correct / total) if total else 0.0
    return CalibrationReport(
        set_version=version,
        total=total,
        correct=correct,
        accuracy=accuracy,
        false_positives=false_positives,
        false_negatives=false_negatives,
        per_case=per_case,
    )


__all__ = [
    "CalibrationCaseResult",
    "CalibrationReport",
    "run_calibration",
]

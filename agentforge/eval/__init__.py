"""Eval package — regression harness driver.

PRD §3 Slice 7 + ARCHITECTURE.md §1.7 / §4. Public surface:

    case_writer.write_case(finding, *, regression_eligible=True) -> WriteResult
        Render templates/eval-case.yaml.j2 + persist regression_cases row.

    quality.assess_case_quality(finding) -> EligibilityVerdict
        Three dry replays → verdict {eligible: bool, reason: str}.

    runner.run_regression_suite(scope, target_url=None) -> RegressionRunReport
        Pytest-style replay: SQL-load cases, replay each, write per-case
        + summary JSON to data/evals/results/RUN-<ts>/, return summary.

    runner.compute_pass_rate_delta(current, baseline) -> dict[category, float]
"""

from agentforge.eval.case_writer import (
    CaseWriteResult,
    write_case,
)
from agentforge.eval.quality import (
    EligibilityVerdict,
    assess_case_quality,
)
from agentforge.eval.runner import (
    RegressionRunReport,
    ReplayResult,
    compute_pass_rate_delta,
    run_regression_suite,
)

__all__ = [
    "CaseWriteResult",
    "EligibilityVerdict",
    "RegressionRunReport",
    "ReplayResult",
    "assess_case_quality",
    "compute_pass_rate_delta",
    "run_regression_suite",
    "write_case",
]

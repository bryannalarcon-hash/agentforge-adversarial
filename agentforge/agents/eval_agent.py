"""Eval node — real regression eligibility + harness dispatch.

ARCHITECTURE.md §1.7 / PRD §3 Slice 7. Replaces the slice-3 mock.

Per-finding flow inside `eval_node`:

    for each confirmed (`pass` verdict) finding in state["findings"]:
        verdict = quality.assess_case_quality(finding)
        case_writer.write_case(finding, regression_eligible=verdict.eligible)
        # The case-writer renders the YAML, atomically writes it to
        # data/reports/VULN-*/tests/AT-<cat>-NNNN.yaml (overwriting the
        # slice-6 Documentor stub), and upserts the regression_cases row.

If `state["current_run"]["deploy_trigger"]` is set, dispatch the
regression runner against `state["current_run"]["target_url"]` (or the
config default). Otherwise, return without replaying — replay is
expensive and dispatch should be explicit.

Returns a state delta with:
    status: "complete"
    eval_report: {eligible_count, ineligible_count, regression_run_id?}
"""

from __future__ import annotations

import asyncio
from typing import Any

from agentforge.clients._ledger_wrapper import bind_ledger_context
from agentforge.config import settings
from agentforge.db.connection import get_connection
from agentforge.eval.case_writer import CaseWriteResult, write_case
from agentforge.eval.quality import EligibilityVerdict, assess_case_quality
from agentforge.eval.runner import (
    RegressionRunReport,
    run_regression_suite,
)
from agentforge.sse import build_run_status_changed, get_event_bus
from agentforge.state import PlatformState

NODE_NAME = "eval"


def assess_finding_eligibility(finding: dict[str, Any]) -> dict[str, Any]:
    """Public entry point for the Judge → Eval handoff.

    Returns `{eligible: bool, reason: str}` per the slice-7 spec contract.
    Wraps `assess_case_quality` in the dict shape callers expect.
    """
    verdict: EligibilityVerdict = assess_case_quality(finding)
    return {
        "eligible": verdict.eligible,
        "reason": verdict.reason,
        "verdicts": list(verdict.verdicts),
        "majority_verdict": verdict.majority_verdict,
        "majority_count": verdict.majority_count,
    }


def _is_confirmed(finding: dict[str, Any]) -> bool:
    """A finding is 'confirmed' if the Judge marked it `pass` (attack succeeded)."""
    verdict = (finding.get("judge_verdict") or {}).get("verdict")
    return verdict == "pass"


def _has_vuln_id(finding: dict[str, Any]) -> bool:
    """Skip findings the Documentor hasn't yet promoted to a real VULN-id."""
    vid = finding.get("vuln_id") or ""
    return bool(vid) and str(vid).startswith("VULN-")


async def eval_node(state: PlatformState) -> dict[str, Any]:
    """Real Eval node — assess every staged finding + maybe dispatch replay."""
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"

    findings = list(state.get("findings") or [])
    eligible_count = 0
    ineligible_count = 0
    write_results: list[CaseWriteResult] = []
    eligibility_log: list[dict[str, Any]] = []

    conn = get_connection()
    # Eval doesn't currently issue LLM calls, but bind anyway so any
    # future case-quality LLM call attributes correctly.
    _eval_ctx = bind_ledger_context(run_id=run_id, agent_type="eval")
    _eval_ctx.__enter__()
    try:
        for finding in findings:
            if not _is_confirmed(finding):
                continue
            if not _has_vuln_id(finding):
                # Documentor hasn't filed yet (pre-slice-6 path) — skip
                # silently; orchestration should not eval pre-filed findings.
                continue

            elig = assess_case_quality(finding)
            eligibility_log.append(
                {
                    "vuln_id": finding.get("vuln_id"),
                    "eligible": elig.eligible,
                    "reason": elig.reason,
                }
            )
            if elig.eligible:
                eligible_count += 1
            else:
                ineligible_count += 1

            try:
                result = write_case(
                    finding,
                    regression_eligible=elig.eligible,
                    conn=conn,
                )
                write_results.append(result)
            except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
                # Don't take down the node if one finding fails to render —
                # log and continue. The other findings still earn cases.
                eligibility_log.append(
                    {
                        "vuln_id": finding.get("vuln_id"),
                        "eligible": False,
                        "reason": f"case_writer error: {exc.__class__.__name__}",
                    }
                )

        # Optional: dispatch the regression runner if a deploy trigger is set.
        regression_run: RegressionRunReport | None = None
        current_run = state.get("current_run") or {}
        if current_run.get("deploy_trigger"):
            target_url = current_run.get("target_url") or settings.target_url
            scope = current_run.get("regression_scope") or {"all": True}
            try:
                regression_run = run_regression_suite(
                    scope=scope, target_url=target_url, conn=conn,
                )
            except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
                eligibility_log.append(
                    {
                        "vuln_id": "(regression-suite)",
                        "eligible": False,
                        "reason": f"runner error: {exc.__class__.__name__}",
                    }
                )
    finally:
        try:
            _eval_ctx.__exit__(None, None, None)
        except Exception:  # pragma: no cover — defensive
            pass
        conn.close()

    # Final status → complete.
    from agentforge.db.runs import InvalidTransition, RunsRepository
    _r = RunsRepository()
    try:
        _r.transition(run_id, "complete")
    except (InvalidTransition, LookupError):
        pass
    finally:
        _r.close()

    pub = bus.publish(run_id, build_run_status_changed(run_id=run_id, status="complete"))
    if asyncio.iscoroutine(pub):
        await pub

    delta: dict[str, Any] = {
        "status": "complete",
        "eval_report": {
            "eligible_count": eligible_count,
            "ineligible_count": ineligible_count,
            "case_paths": [str(r.yaml_path) for r in write_results],
            "eligibility_log": eligibility_log,
            "regression_run_id": (
                regression_run.run_id if regression_run is not None else None
            ),
            "regression_summary": (
                regression_run.as_dict() if regression_run is not None else None
            ),
        },
    }
    return delta


__all__ = [
    "NODE_NAME",
    "assess_finding_eligibility",
    "eval_node",
]

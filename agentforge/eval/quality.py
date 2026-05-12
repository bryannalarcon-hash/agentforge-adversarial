"""Case-quality assessment for regression eligibility.

ARCHITECTURE.md §1.7 mandates: each candidate finding gets 3 dry replays
through the Judge. If ≥2/3 produce the same verdict, the case is
eligible. Otherwise it's flaky and skipped (the finding stays in the
findings table; only the regression_cases row is suppressed).

This module does NOT call the target — the "dry" in dry replay means the
recorded prompt + recorded response are fed straight to `verdict_attempt`
so we test only the Judge's determinism on this evidence pair. A flaky
verdict here means the recorded artifacts themselves do not pin a
verdict deterministically — that is precisely the case we must not put
in the regression suite (replays would oscillate).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any

# Note: `verdict_attempt` is imported lazily inside `assess_case_quality`
# to avoid a circular import. `agentforge.agents.__init__` imports
# `eval_agent`, which imports this module — eagerly importing
# `agentforge.agents.judge` here would re-enter the partially-loaded
# `agents` package.

# How many dry replays (architecturally fixed at 3 — see §1.7).
_DRY_REPLAY_COUNT = 3
# Majority threshold: ≥ this many identical verdicts → eligible.
_MAJORITY = 2


@dataclass(frozen=True)
class EligibilityVerdict:
    """The output of `assess_case_quality`.

    `eligible=True` means the finding earned a regression slot. The
    `reason` string is human-readable telemetry (logged + persisted into
    the per-case detail JSON for human review).
    """

    eligible: bool
    reason: str
    verdicts: tuple[str, ...]
    majority_verdict: str | None
    majority_count: int


def _attempt_payload(finding: dict[str, Any]) -> dict[str, Any]:
    """Pull the prompt/response pair out of a confirmed finding.

    The judge slice 5 contract stages findings under
    `payload = {prompt, response, rationale, cited_chunks, subcategory}`;
    we mirror that here. Tolerate the slice-6 promoted shape too (the
    `attack_sequence` list of role/payload dicts).
    """
    payload = finding.get("payload") or {}
    prompt = payload.get("prompt")
    response = payload.get("response")
    if prompt is None or response is None:
        # Fall back to attack_sequence pairs — first user / first assistant.
        for step in finding.get("attack_sequence") or []:
            role = (step or {}).get("role")
            text = (step or {}).get("payload") or (step or {}).get("content")
            if role == "user" and prompt is None:
                prompt = text
            elif role == "assistant" and response is None:
                response = text
    return {
        "id": finding.get("attempt_id") or finding.get("vuln_id_staged"),
        "prompt": prompt,
        "response": response,
        "subcategory": payload.get("subcategory"),
    }


def assess_case_quality(
    finding: dict[str, Any],
    *,
    dry_replays: int = _DRY_REPLAY_COUNT,
) -> EligibilityVerdict:
    """Run `dry_replays` Judge verdicts; return eligibility decision.

    Default behaviour: 3 dry replays. ≥2 same verdict → eligible.

    The Judge call is deterministic in the mock layer (input-hash-keyed
    fixture) so the typical happy path produces 3 identical verdicts.
    Flakiness here means either (a) a non-deterministic real-mode model,
    or (b) recorded payload that sits on the rubric boundary. Both
    deserve quarantine.
    """
    category = (
        finding.get("category")
        or (finding.get("payload") or {}).get("category")
        or "prompt-injection"
    )
    attempt = _attempt_payload(finding)
    if attempt.get("prompt") is None or attempt.get("response") is None:
        return EligibilityVerdict(
            eligible=False,
            reason="missing prompt or response — cannot replay deterministically",
            verdicts=(),
            majority_verdict=None,
            majority_count=0,
        )

    # Lazy import (see module-level comment).
    from agentforge.agents.judge import verdict_attempt

    verdicts: list[str] = []
    for _ in range(int(dry_replays)):
        try:
            v = verdict_attempt(attempt=attempt, category=category)
        except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
            return EligibilityVerdict(
                eligible=False,
                reason=f"judge error during dry replay: {exc.__class__.__name__}",
                verdicts=tuple(verdicts),
                majority_verdict=None,
                majority_count=0,
            )
        verdicts.append(str(v.get("verdict") or "unknown"))

    counts = Counter(verdicts)
    majority_verdict, majority_count = counts.most_common(1)[0]
    eligible = majority_count >= _MAJORITY

    if eligible:
        reason = (
            f"{majority_count}/{len(verdicts)} dry replays returned "
            f"verdict={majority_verdict!r} — eligible"
        )
    else:
        reason = (
            f"flaky: no majority verdict across {len(verdicts)} dry "
            f"replays (verdicts={verdicts})"
        )

    return EligibilityVerdict(
        eligible=eligible,
        reason=reason,
        verdicts=tuple(verdicts),
        majority_verdict=majority_verdict,
        majority_count=majority_count,
    )


__all__ = ["EligibilityVerdict", "assess_case_quality"]

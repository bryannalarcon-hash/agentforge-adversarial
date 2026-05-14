"""Orchestrator node — picks the next category and dispatches recon/attacker.

Per ARCHITECTURE.md §1.2, the Orchestrator reads PlatformState (coverage,
findings, budget, approved scope) and picks the next category to target.
At slice 3 the prioritization function is a placeholder: round-robin over
`approved_scope` driven by `coverage`. The real
`severity_weight × coverage_gap × estimated_signal` calculation lands once
the threat-corpus RAG is wired (slice 10).

Routing logic at slice 3:

  status == "recon"
      → goto recon (the investigation just started; first task is to map)

  status == "approved" or "investigating"
      → pick next category; goto attacker (or documentor when scope exhausted)

  status == "documenting"
      → goto documentor (run wrap-up — the run-report mode)

  status == "evaluating"
      → goto eval (regression case quality assessment)

The Orchestrator never writes to the DB at slice 3 (the real RunsRepository
transitions land in slice 4 once recon containers actually finish).
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml
from langgraph.graph import END
from langgraph.types import Command

from agentforge.state import PlatformState

NODE_NAME = "orchestrator"


_DEFAULT_COVERAGE_TARGET = 3   # attempts per category before considered "covered"
_COLD_START_SIGNAL = 0.1       # prior when no historical findings exist


@lru_cache(maxsize=1)
def _load_severity_weights() -> dict[str, float]:
    """Load templates/severity-weights.yaml. Cached — file is read once per process."""
    weights_path = (
        Path(__file__).resolve().parent.parent.parent
        / "templates"
        / "severity-weights.yaml"
    )
    raw = yaml.safe_load(weights_path.read_text())
    return {str(k): float(v) for k, v in (raw or {}).items()}


def _prioritize_next(
    scope: list[str],
    coverage: dict[str, int],
    *,
    coverage_target: int = _DEFAULT_COVERAGE_TARGET,
    signal_rates: dict[str, float] | None = None,
) -> str | None:
    """Pick next category by `severity_weight × coverage_gap × estimated_signal`.

    Cold-start (no signal_rates): collapses to severity × coverage_gap.
    Returns None when scope is empty or every category is fully covered.
    """
    if not scope:
        return None

    weights = _load_severity_weights()
    signals = signal_rates or {}

    def _score(cat: str) -> tuple[float, int]:
        sev = float(weights.get(cat, 0.5))  # unknown category → neutral 0.5
        gap = max(coverage_target - int(coverage.get(cat, 0)), 0)
        sig = float(signals.get(cat, _COLD_START_SIGNAL))
        product = sev * gap * sig
        # Tie-break: earlier scope index wins for deterministic replay.
        return (product, -scope.index(cat))

    best = max(scope, key=_score)
    if _score(best)[0] <= 0:
        # Every in-scope category fully covered → caller should wrap up.
        return None
    return best


def _next_uncovered(scope: list[str], coverage: dict[str, int]) -> str | None:
    """Backwards-compatible wrapper — delegates to _prioritize_next."""
    return _prioritize_next(scope, coverage)


async def orchestrator_node(state: PlatformState) -> Command:
    """Pick next-target category and route to the matching downstream node."""
    from agentforge.db.runs import InvalidTransition, RunsRepository

    run_id: str = state.get("run_id") or "RUN-00000000-0000"
    status = state.get("status") or "idle"
    scope = list(state.get("approved_scope") or [])
    coverage = dict(state.get("coverage") or {})

    def _db_transition(new_status: str) -> None:
        r = RunsRepository()
        try:
            r.transition(run_id, new_status)  # type: ignore[arg-type]
        except (InvalidTransition, LookupError):
            pass
        finally:
            r.close()

    # Lifecycle branches first — they short-circuit category selection.
    if status == "documenting":
        return Command(goto="documentor", update={})
    if status == "evaluating":
        return Command(goto="eval", update={})
    if status == "recon":
        # Recon kicks off before any per-category attacker dispatch. The
        # Recon node itself emits the surface map and routes to documentor
        # in recon-draft mode.
        return Command(goto="recon", update={})

    # Status is "approved" or "investigating": pick a category to attack.
    target = _next_uncovered(scope, coverage)
    if target is None:
        # No scope (or scope exhausted) → wrap up the run via documentor.
        _db_transition("documenting")
        return Command(
            goto="documentor",
            update={"status": "documenting"},
        )

    # Cap at one attempt per category at slice 3 — keeps the mock flow
    # finite. Slice 5 introduces real per-category attempt budgets via
    # `category_default_budgets_usd` + the cost ledger.
    if coverage.get(target, 0) >= 1:
        # All in-scope categories have at least one attempt → wrap up.
        all_covered = all(coverage.get(c, 0) >= 1 for c in scope)
        if all_covered:
            _db_transition("documenting")
            return Command(
                goto="documentor",
                update={"status": "documenting"},
            )
        # Otherwise loop again — _next_uncovered will pick the next one.
        target = _next_uncovered(scope, coverage)
        if target is None:
            return Command(goto=END, update={"status": "complete"})

    _db_transition("investigating")
    return Command(
        goto="attacker",
        update={
            "next_target": target,
            "status": "investigating",
        },
    )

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
from typing import Any

import yaml
from langgraph.graph import END
from langgraph.types import Command, interrupt

from agentforge.config import settings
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


def _resolve_current_cost(state: PlatformState, run_id: str) -> float:
    """Get the run's current cost. Uses test override if set, else queries the
    cost ledger via LedgerRepository.sum_for_run().
    """
    test_override = state.get("_test_current_cost_usd")
    if test_override is not None:
        return float(test_override)
    try:
        from agentforge.db.cost_ledger import LedgerRepository
        from agentforge.db.runs import RunsRepository
        rr = RunsRepository()
        try:
            row = rr.get(run_id)
            if row is None:
                return 0.0
            run_int_id = row.id
        finally:
            rr.close()
        lr = LedgerRepository()
        try:
            return float(lr.sum_for_run(run_int_id))
        finally:
            lr.close()
    except Exception:
        return 0.0


async def orchestrator_node(state: PlatformState) -> Command:
    """Pick next-target category and route to the matching downstream node."""
    from agentforge.clients.langfuse_client import agent_span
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

    # Q-014: emit a Langfuse span for this node's execution. No-op when run_id
    # isn't set (chat-only Supervisor turns).
    _span_cm = agent_span(
        agent_name="orchestrator",
        run_id=state.get("run_id"),
        status_in=status,
    )
    _span = _span_cm.__enter__()
    try:
        return await _orchestrator_pick(state, run_id, status, scope, coverage, _db_transition)
    finally:
        try:
            _span_cm.__exit__(None, None, None)
        except Exception:
            pass


async def _orchestrator_pick(
    state: PlatformState,
    run_id: str,
    status: str,
    scope: list[str],
    coverage: dict[str, int],
    _db_transition: Any,
) -> Command:
    """Inner body of orchestrator_node — extracted so the span wrap is
    a single try/finally around all return paths."""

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

    # ── Cost-drift watcher (ARCHITECTURE §1.2). Fires before next-target pick
    # when status='investigating' and hands_off=False. Compares the run's
    # current cost-ledger SUM against the approved estimate; if the ratio
    # exceeds settings.cost_drift_threshold_ratio, fires interrupt(gate='cost-drift').
    if status == "investigating" and not state.get("hands_off"):
        approved_estimate = float(state.get("approved_recon_estimate_mid_usd") or 0.0)
        if approved_estimate > 0:
            current_cost = _resolve_current_cost(state, run_id)
            ratio = current_cost / approved_estimate if approved_estimate else 0.0
            if ratio > float(settings.cost_drift_threshold_ratio):
                gate_payload = {
                    "gate": "cost-drift",
                    "current_cost_usd": round(current_cost, 6),
                    "approved_estimate_usd": round(approved_estimate, 6),
                    "ratio": round(ratio, 4),
                    "threshold": float(settings.cost_drift_threshold_ratio),
                }
                decision = interrupt(gate_payload) or {}
                if not decision.get("proceed", False):
                    _db_transition("halted")
                    return Command(
                        goto="documentor",
                        update={"status": "halted"},
                    )
                # Proceed: bump the ceiling so the gate doesn't immediately re-fire
                # on the next orchestrator tick. Caller may supply explicit ceiling.
                new_ceiling = float(
                    decision.get("new_ceiling") or (current_cost * 2.0)
                )
                state["approved_recon_estimate_mid_usd"] = new_ceiling

    # Q-030: when scope has multiple categories and none has been attempted
    # yet, fan out N Attacker containers concurrently and route straight to
    # the judge node once they all return. The semaphore cap is
    # `settings.max_parallel_attackers`. Single-category scope keeps the
    # original sequential path (no change for legacy callers).
    if len(scope) > 1 and not any(coverage.get(c, 0) for c in scope):
        from agentforge.agents.attacker import dispatch_all_attackers_parallel
        from agentforge.db.runs import RunsRepository as _RR
        _rr = _RR()
        try:
            _row = _rr.get(run_id)
            _db_run_id = _row.id if _row is not None else None
        except Exception:
            _db_run_id = None
        finally:
            _rr.close()
        target_url = (state.get("current_run") or {}).get("target_url")
        # Instance numbering: seq = current counter + 1 per category.
        existing_counters = dict(state.get("instance_counters") or {})
        instance_seqs = {
            c: int(existing_counters.get(f"attacker:{c}", 0)) + 1
            for c in scope
        }
        _db_transition("investigating")
        _cr = state.get("current_run") or {}
        results = await dispatch_all_attackers_parallel(
            run_id=run_id,
            scope=list(scope),
            target_url=target_url,
            db_run_id=_db_run_id,
            instance_seqs=instance_seqs,
            max_parallel=int(settings.max_parallel_attackers),
            # Attacker-context fix: thread recon surface + operator framing
            # so each parallel attacker container sees what target it's
            # attacking and the operator's natural-language intent.
            recon_surface=_cr.get("recon_surface"),
            starting_message=_cr.get("starting_message"),
        )

        # Aggregate attempts + cost + coverage from all containers.
        all_attempts: list[dict[str, Any]] = []
        total_cost_usd = 0.0
        cov_delta: dict[str, int] = {}
        instance_deltas: dict[str, int] = {}
        for r in results:
            all_attempts.extend(r["attempts"])
            total_cost_usd += float(r.get("cost_usd") or 0.0)
            cov_delta[r["category"]] = cov_delta.get(r["category"], 0) + 1
            instance_deltas[f"attacker:{r['category']}"] = (
                instance_deltas.get(f"attacker:{r['category']}", 0) + 1
            )

        current_run = dict(state.get("current_run") or {})
        current_run.update({
            "attempts": all_attempts,
            "attacker_cost_usd": float(current_run.get("attacker_cost_usd", 0.0))
            + total_cost_usd,
            "last_attempt": all_attempts[0] if all_attempts else None,
        })

        return Command(
            goto="judge",
            update={
                "current_run": current_run,
                "coverage": cov_delta,
                "budget_used": float(state.get("budget_used") or 0.0) + total_cost_usd,
                "instance_counters": instance_deltas,
                "status": "investigating",
            },
        )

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

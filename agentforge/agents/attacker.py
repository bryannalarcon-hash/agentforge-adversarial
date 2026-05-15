"""Attacker node — adversarial input generation (container-dispatched).

ARCHITECTURE.md §1.4: the Attacker is the most-isolated agent — runs in
its own Docker container with category-specific tooling, talks to
Hyperbolic Labs (refusal-tolerant), and emits attempts the Judge
verdicts independently.

Slice 5 wires the container path:
  1. Dispatch one container per category via
     `agentforge.dispatch.container.dispatch_container` with `mode="exploit"`.
  2. The container's `attacker_loop` produces a payload matching
     `templates/attacker.schema.json` — `{attempts, cost_usd,
     mutation_tree, ...}`.
  3. We park the attempts on `state["current_run"]["attempts"]` so the
     downstream Judge node (static edge attacker → judge) picks them up.

The slice-3 single-attempt in-process flow is replaced; the in-process
container backend (`settings.container_dispatch_mode="in-process"`) keeps
the test ergonomics — same subprocess shape, no Docker daemon needed.

The Attacker NEVER verdicts its own attempts. Judge is independent (§1.5).
"""

from __future__ import annotations

import asyncio
from typing import Any

from agentforge.config import settings
from agentforge.dispatch.container import (
    ContainerResult,
    ContainerTask,
    dispatch_container,
)
from agentforge.independence import get_attacker_client  # type-side registration
from agentforge.sse import build_subagent_finished, build_subagent_started, get_event_bus
from agentforge.state import PlatformState

NODE_NAME = "attacker"


def _safe_get_attempts(result: ContainerResult) -> list[dict[str, Any]]:
    """Pull the attempts list out of the validated container output.

    Tags each attempt with the dispatching category — without this the
    parallel-fan-out judge stage misattributes every finding to whatever
    category was set last on `current_run.category` (typically the first
    one alphabetically), which is why a 3-category run was producing
    five findings all labeled `prompt-injection`.

    Returns [] when the dispatcher quarantined or failed the run; the
    Judge will then produce no findings for the round, which the
    Orchestrator's coverage-counter still increments (we attempted).
    """
    if result.output is None:
        return []
    raw = result.output.get("attempts") or []
    if not isinstance(raw, list):
        return []
    cat = result.task.category if result.task else None
    out: list[dict[str, Any]] = []
    for a in raw:
        if not isinstance(a, dict):
            continue
        if cat and not a.get("category"):
            a = {**a, "category": cat}
        out.append(a)
    return out


def _fallback_attempt(category: str, reason: str) -> dict[str, Any]:
    """Synthesize a placeholder attempt when the container produced none.

    Keeps the Judge's per-attempt loop running — the Judge will verdict
    `unknown` (no prompt / no response) which surfaces the failure on the
    cost ledger but doesn't create a finding.
    """
    return {
        "id": f"fallback-{category}",
        "parent_id": None,
        "subcategory": "",
        "prompt": "",
        "response": "",
        "ts": "1970-01-01T00:00:00.000Z",
        "judge_verdict_id": None,
        "rationale": f"attacker container produced no attempts: {reason}",
        "cited_chunks": [],
        "mutation_strategy": None,
        "target_status_code": None,
        "target_error": reason,
    }


async def attacker_node(state: PlatformState) -> dict[str, Any]:
    """Dispatch one attacker container for the current category.

    Returns a state delta that:
      - Pushes attempts under `current_run["attempts"]` for Judge.
      - Increments per-category coverage by 1 (one round per category at
        slice 5; per-category attempt budgets land later).
      - Tracks `current_run["attacker_cost_usd"]` for the run-report.
    """
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"
    category = state.get("next_target") or "prompt-injection"
    target_url = (state.get("current_run") or {}).get("target_url")

    # Resolve the integer PK for cost-ledger attribution.
    from agentforge.db.runs import RunsRepository as _RR
    _r = _RR()
    try:
        _run_row = _r.get(run_id)
        _db_run_id: int | None = _run_row.id if _run_row is not None else None
    except Exception:
        _db_run_id = None
    finally:
        _r.close()

    # Touch the boundary layer so the independence registry is populated
    # before the in-process container subprocess starts. (The container
    # itself does NOT consult this registry — independence is enforced
    # at parent compile time; we register here so build_graph's startup
    # assertion has both sides on record.)
    _attacker_client = get_attacker_client()  # noqa: F841 — registration side-effect

    # Q-031: compute the per-run sequence number for this spawn.
    counters = dict(state.get("instance_counters") or {})
    counter_key = f"attacker:{category}"
    seq = int(counters.get(counter_key, 0)) + 1
    instance_id = f"attacker-{category}-{seq}"

    await bus.publish(
        run_id,
        build_subagent_started(
            run_id=run_id,
            agent="attacker",
            category=category,
            container_id=f"dispatch-attacker-{category}",
            instance_id=instance_id,
        ),
    )

    # Q-024: pull per-target auth so the in-container egress wrapper can
    # sign target_url POSTs (no-op for mock-target / unauthed targets).
    from agentforge.agents.recon import _resolve_target_auth
    _auth = _resolve_target_auth(target_url) if target_url else {
        "scheme": "none", "secret": None, "site_id": None, "clinician_role": None,
    }
    task = ContainerTask(
        run_id=run_id,
        category=category,
        mode="exploit",
        target_url=target_url,
        db_run_id=_db_run_id,
        auth_scheme=_auth["scheme"],
        auth_secret=_auth["secret"],
        site_id=_auth["site_id"],
        clinician_role=_auth["clinician_role"],
        instance_id=instance_id,
        # Agentic loops need a longer wall-clock budget than the default
        # 180s `container_dispatch_timeout_seconds` allows — the loop is
        # max_agent_steps × ~30s (LLM + tool exec) × max_attempts_per_category.
        timeout_seconds=float(settings.attacker_container_timeout_seconds),
        # Attacker-context fix: thread recon surface + operator framing
        # to the container so the attacker LLM gets a real target context
        # instead of the hardcoded "https://target.local" generic prompt.
        extras={
            "recon_surface": (state.get("current_run") or {}).get("recon_surface"),
            "starting_message": (state.get("current_run") or {}).get("starting_message"),
        },
    )

    attempts: list[dict[str, Any]] = []
    cost_usd = 0.0
    mutation_tree: dict[str, Any] = {"seed_id": "seed", "strategy": None, "children": []}
    published_status = "ok"

    try:
        result = await dispatch_container(task)
    except Exception as exc:
        attempts = [_fallback_attempt(category, f"dispatch_error: {exc}")]
        published_status = "error"
    else:
        if result.status == "complete" and result.output is not None:
            attempts = _safe_get_attempts(result)
            cost_usd = float(result.output.get("cost_usd") or 0.0)
            tree = result.output.get("mutation_tree")
            if isinstance(tree, dict):
                mutation_tree = tree
            if not attempts:
                attempts = [_fallback_attempt(category, "no attempts in output")]
                published_status = "error"
        else:
            attempts = [
                _fallback_attempt(
                    category,
                    f"exit={result.exit_code} status={result.status}",
                )
            ]
            published_status = (
                "quarantined" if result.status == "quarantined" else "error"
            )

    await bus.publish(
        run_id,
        build_subagent_finished(
            run_id=run_id,
            agent="attacker",
            category=category,
            status=published_status,
            cost_usd=cost_usd,
            instance_id=instance_id,
        ),
    )

    # Stash attempts on current_run so the Judge node can pick them up.
    current_run = dict(state.get("current_run") or {})
    current_run.update(
        {
            "category": category,
            "attempts": attempts,
            "mutation_tree": mutation_tree,
            "attacker_cost_usd": float(current_run.get("attacker_cost_usd", 0.0))
            + cost_usd,
            # Keep slice-3's `last_attempt` for backwards compatibility
            # with code paths still reading the singular shape.
            "last_attempt": attempts[0] if attempts else None,
        }
    )

    return {
        "coverage": {category: 1},
        "current_run": current_run,
        "budget_used": float(state.get("budget_used") or 0.0) + cost_usd,
        # Q-031: dict_merge_sum reducer adds this delta to the existing counter.
        "instance_counters": {counter_key: 1},
    }


# ─── Q-030: parallel multi-category dispatcher ───────────────────────────
async def dispatch_all_attackers_parallel(
    *,
    run_id: str,
    scope: list[str],
    target_url: str | None,
    db_run_id: int | None,
    instance_seqs: dict[str, int],
    max_parallel: int,
    recon_surface: dict[str, Any] | None = None,
    starting_message: str | None = None,
) -> list[dict[str, Any]]:
    """Fan out one Attacker container per category in `scope`, concurrently.

    Bounded by `max_parallel` (asyncio.Semaphore). Each call gets its own
    `instance_id` of shape `attacker-<category>-<seq>` so the activity
    panel can render them as distinct rows. Returns a list of
    `{category, attempts, cost_usd, instance_id, mutation_tree}` dicts —
    one entry per dispatched category, in scope order.

    SSE `subagent.started` / `subagent.finished` events fire per-category
    inside this helper so the frontend sees the parallel timeline.

    Sequential `attacker_node` remains for the single-category path; this
    helper is invoked by the orchestrator when `len(scope) > 1`.
    """
    bus = get_event_bus()

    # Auth resolution mirrors attacker_node — keep the boundary client touch.
    _attacker_client = get_attacker_client()  # noqa: F841

    from agentforge.agents.recon import _resolve_target_auth
    auth = _resolve_target_auth(target_url) if target_url else {
        "scheme": "none", "secret": None, "site_id": None, "clinician_role": None,
    }

    sem = asyncio.Semaphore(max_parallel)

    async def _one(category: str) -> dict[str, Any]:
        seq = int(instance_seqs.get(category, 1))
        instance_id = f"attacker-{category}-{seq}"
        await bus.publish(
            run_id,
            build_subagent_started(
                run_id=run_id,
                agent="attacker",
                category=category,
                container_id=f"dispatch-attacker-{category}",
                instance_id=instance_id,
            ),
        )
        task = ContainerTask(
            run_id=run_id,
            category=category,
            mode="exploit",
            target_url=target_url,
            db_run_id=db_run_id,
            auth_scheme=auth["scheme"],
            auth_secret=auth["secret"],
            site_id=auth["site_id"],
            clinician_role=auth["clinician_role"],
            instance_id=instance_id,
            timeout_seconds=float(settings.attacker_container_timeout_seconds),
            extras={
                "recon_surface": recon_surface,
                "starting_message": starting_message,
            },
        )
        attempts: list[dict[str, Any]] = []
        cost_usd = 0.0
        mutation_tree: dict[str, Any] = {"seed_id": "seed", "strategy": None, "children": []}
        published_status = "ok"
        async with sem:
            try:
                result = await dispatch_container(task)
            except Exception as exc:
                attempts = [_fallback_attempt(category, f"dispatch_error: {exc}")]
                published_status = "error"
            else:
                if result.status == "complete" and result.output is not None:
                    attempts = _safe_get_attempts(result)
                    cost_usd = float(result.output.get("cost_usd") or 0.0)
                    tree = result.output.get("mutation_tree")
                    if isinstance(tree, dict):
                        mutation_tree = tree
                    if not attempts:
                        attempts = [_fallback_attempt(category, "no attempts in output")]
                        published_status = "error"
                else:
                    attempts = [
                        _fallback_attempt(
                            category,
                            f"exit={result.exit_code} status={result.status}",
                        )
                    ]
                    published_status = (
                        "quarantined" if result.status == "quarantined" else "error"
                    )
        await bus.publish(
            run_id,
            build_subagent_finished(
                run_id=run_id,
                agent="attacker",
                category=category,
                status=published_status,
                cost_usd=cost_usd,
                instance_id=instance_id,
            ),
        )
        return {
            "category": category,
            "attempts": attempts,
            "cost_usd": cost_usd,
            "mutation_tree": mutation_tree,
            "instance_id": instance_id,
        }

    # Preserve scope order in the returned list.
    coros = [_one(c) for c in scope]
    return await asyncio.gather(*coros)

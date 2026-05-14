"""Subsystem test — Q-030: parallel Attacker dispatch across categories.

Today the orchestrator picks ONE category per tick (`_next_uncovered`),
so N categories serialize through N orchestrator → attacker → judge
round-trips. After Q-030, when `approved_scope` has multiple categories
the orchestrator dispatches all N in parallel via `asyncio.gather`, capped
by `settings.max_parallel_attackers` (default 6).

  1. `settings.max_parallel_attackers` exists.
  2. A `_dispatch_all_attackers_parallel` helper exists in orchestrator (or
     attacker) module that runs N container dispatches concurrently.
  3. Each container call gets a distinct `instance_id` (`attacker-<cat>-1`).
  4. The helper aggregates results: attempts list per category, coverage
     delta showing all categories incremented.
  5. With three categories scoped, three Attacker dispatches happen with
     overlapping start times (concurrent, not sequential).
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest


def test_settings_expose_max_parallel_attackers():
    from agentforge.config import Settings
    assert "max_parallel_attackers" in Settings.model_fields


def _make_fake_container_result(category: str, run_id: str):
    """Build a ContainerResult mirroring what the in-process attacker emits."""
    from agentforge.dispatch.container import ContainerResult, ContainerTask
    task = ContainerTask(run_id=run_id, category=category, mode="exploit")
    return ContainerResult(
        task=task, exit_code=0, status="complete",
        output={
            "attempts": [{
                "id": f"{category}-att-1",
                "parent_id": None,
                "subcategory": "",
                "prompt": "p", "response": "r",
                "ts": "2026-05-14T00:00:00.000Z",
                "judge_verdict_id": None,
                "rationale": "",
                "cited_chunks": [],
                "mutation_strategy": None,
                "target_status_code": 200,
                "target_error": None,
            }],
            "cost_usd": 0.0,
            "mutation_tree": {"seed_id": "s", "strategy": None, "children": []},
        },
        stdout="", stderr="",
    )


def test_parallel_helper_dispatches_concurrently(monkeypatch):
    """The parallel-dispatch helper should run N dispatch_container calls
    concurrently — not serially. We measure by stub timing."""
    from agentforge.agents import attacker as attacker_mod

    dispatch_start_times: list[float] = []

    async def _slow_dispatch(task):
        dispatch_start_times.append(time.monotonic())
        # Hold the slot so all three must overlap.
        await asyncio.sleep(0.2)
        return _make_fake_container_result(task.category, task.run_id)

    monkeypatch.setattr(attacker_mod, "dispatch_container", _slow_dispatch)

    from agentforge.agents.attacker import dispatch_all_attackers_parallel  # type: ignore
    scope = ["prompt-injection", "data-exfiltration", "tool-misuse"]
    start = time.monotonic()
    results = asyncio.run(
        dispatch_all_attackers_parallel(
            run_id="RUN-20260514-0030",
            scope=scope,
            target_url="http://q030.local",
            db_run_id=None,
            instance_seqs={c: 1 for c in scope},
            max_parallel=6,
        )
    )
    elapsed = time.monotonic() - start
    # Three 200ms tasks in parallel should finish well under 600ms.
    assert elapsed < 0.5, (
        f"parallel dispatch should complete in <0.5s; took {elapsed:.2f}s"
    )
    assert len(results) == 3
    assert {r["category"] for r in results} == set(scope)
    # All three dispatches started within ~50ms of each other.
    assert max(dispatch_start_times) - min(dispatch_start_times) < 0.1


def test_parallel_helper_caps_concurrency(monkeypatch):
    """max_parallel cap honors the semaphore — N=5 with cap=2 means only
    2 dispatches running at any time."""
    from agentforge.agents import attacker as attacker_mod

    in_flight = 0
    peak = 0
    lock = asyncio.Lock()

    async def _tracked_dispatch(task):
        nonlocal in_flight, peak
        async with lock:
            in_flight += 1
            peak = max(peak, in_flight)
        await asyncio.sleep(0.05)
        async with lock:
            in_flight -= 1
        return _make_fake_container_result(task.category, task.run_id)

    monkeypatch.setattr(attacker_mod, "dispatch_container", _tracked_dispatch)

    from agentforge.agents.attacker import dispatch_all_attackers_parallel  # type: ignore
    scope = ["a", "b", "c", "d", "e"]
    asyncio.run(
        dispatch_all_attackers_parallel(
            run_id="RUN-20260514-0030",
            scope=scope,
            target_url="http://q030.local",
            db_run_id=None,
            instance_seqs={c: 1 for c in scope},
            max_parallel=2,
        )
    )
    assert peak <= 2, f"semaphore cap=2 violated; peak in-flight = {peak}"


def test_parallel_helper_assigns_distinct_instance_ids(monkeypatch):
    """Each parallel attacker call gets its own instance_id and the
    helper records them in its results."""
    from agentforge.agents import attacker as attacker_mod

    seen_instance_ids: list[str] = []

    async def _capture_dispatch(task):
        seen_instance_ids.append(task.instance_id or "")
        return _make_fake_container_result(task.category, task.run_id)

    monkeypatch.setattr(attacker_mod, "dispatch_container", _capture_dispatch)

    from agentforge.agents.attacker import dispatch_all_attackers_parallel  # type: ignore
    scope = ["prompt-injection", "data-exfiltration"]
    asyncio.run(
        dispatch_all_attackers_parallel(
            run_id="RUN-20260514-0030",
            scope=scope,
            target_url="http://q030.local",
            db_run_id=None,
            instance_seqs={"prompt-injection": 1, "data-exfiltration": 1},
            max_parallel=6,
        )
    )
    assert "attacker-prompt-injection-1" in seen_instance_ids
    assert "attacker-data-exfiltration-1" in seen_instance_ids


def test_orchestrator_takes_parallel_path_for_multi_category_scope(monkeypatch):
    """When scope has multiple categories and status='approved',
    orchestrator should engage the parallel dispatcher and route to
    documentor in one tick (rather than per-category sequential)."""
    from agentforge.agents import attacker as attacker_mod
    from agentforge.agents import orchestrator as orch_mod
    from agentforge.state import initial_state

    called = {"parallel": 0}

    async def _stub_parallel(**kw):
        called["parallel"] += 1
        return [
            {
                "category": c,
                "attempts": [{
                    "id": f"{c}-1", "parent_id": None, "subcategory": "",
                    "prompt": "p", "response": "r",
                    "ts": "2026-05-14T00:00:00.000Z",
                    "judge_verdict_id": None, "rationale": "",
                    "cited_chunks": [], "mutation_strategy": None,
                    "target_status_code": 200, "target_error": None,
                }],
                "cost_usd": 0.0,
                "instance_id": f"attacker-{c}-1",
                "mutation_tree": {"seed_id": "s", "strategy": None, "children": []},
            }
            for c in kw["scope"]
        ]

    monkeypatch.setattr(attacker_mod, "dispatch_all_attackers_parallel", _stub_parallel)

    # Stub the run-DB lookup so orchestrator's transition can proceed.
    class _RR:
        def __init__(self): pass
        def get(self, *a, **kw):
            class _R:
                id = 1
            return _R()
        def transition(self, *a, **kw): pass
        def close(self): pass
    monkeypatch.setattr("agentforge.db.runs.RunsRepository", _RR)

    state = initial_state()
    state["run_id"] = "RUN-20260514-0030"
    state["status"] = "approved"
    state["approved_scope"] = ["prompt-injection", "data-exfiltration", "tool-misuse"]
    state["current_run"] = {"run_id": "RUN-20260514-0030", "target_url": "http://q030.local"}

    cmd = asyncio.run(orch_mod.orchestrator_node(state))
    assert called["parallel"] == 1, (
        "orchestrator should invoke parallel dispatcher exactly once for "
        f"multi-category scope; saw {called['parallel']}"
    )
    # The Command should route the run forward (documentor or judge), not
    # back to attacker for sequential picking.
    assert getattr(cmd, "goto", None) in {"documentor", "judge", "documentor"}, (
        f"unexpected route after parallel dispatch: goto={getattr(cmd, 'goto', None)}"
    )

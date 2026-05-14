"""Subsystem test — slice-3 acceptance.

Runs the full 7-node mock graph end-to-end (hands_off=True so the
recon-approval gate is bypassed) and asserts:

  1. Final state.status == "complete".
  2. The SSE event stream contains the expected lifecycle sequence:
       run.status_changed (recon) →
       subagent.started (recon) → subagent.finished (recon) →
       finding.discovered →
       run.status_changed (complete)
  3. Every event published to the bus validates against
     `templates/sse-events.schema.json`.

Slice 3's `build_graph()` exposes `in_memory=True` to swap in
`MemorySaver`. We use that — slice-3 acceptance is *the flow*, not
the checkpointer's persistence (which is exercised by slice-1 DB tests).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from agentforge.graph import build_graph
from agentforge.sse import bus as bus_mod
from agentforge.state import initial_state


# Independent schema load — proves the events on the wire match the
# canonical contract the frontend will read.
_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "templates"
    / "sse-events.schema.json"
)
with _SCHEMA_PATH.open("r", encoding="utf-8") as _fh:
    _SCHEMA = json.load(_fh)
_VALIDATOR = Draft202012Validator(_SCHEMA)

RUN_ID = "RUN-20260512-0001"


@pytest.fixture(autouse=True)
def _force_mock_mode(monkeypatch):
    """Force mock APIs so the in-process dispatcher uses deterministic fixtures
    instead of calling real Anthropic/Hyperbolic endpoints."""
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    # Propagate to all already-imported agentforge modules.
    import sys
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass
    yield
    cfg_mod.get_settings.cache_clear()


@pytest.fixture
def fresh_bus():
    """Replace the SSE bus singleton with a fresh instance per test."""
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


async def _drain_bus(
    bus: bus_mod.EventBus, run_id: str, *, stop_event: asyncio.Event
) -> list[dict[str, Any]]:
    """Subscribe to `run_id` and accumulate events until `stop_event`
    fires. Returns the captured list (chronological order).
    """
    out: list[dict[str, Any]] = []
    async for evt in bus.subscribe(run_id):
        out.append(evt)
        if stop_event.is_set():
            return out
    return out  # pragma: no cover


async def test_hands_off_full_flow_through_seven_nodes(fresh_bus):
    """End-to-end mock investigation through Supervisor → Orchestrator →
    Recon → recon_approval (skipped via hands_off) → Orchestrator →
    Attacker → Judge → Orchestrator → Documentor → Eval → END.

    Asserts final status, SSE event ordering, and per-event schema validity.
    """
    received: list[dict[str, Any]] = []

    async def _consume():
        async for evt in fresh_bus.subscribe(RUN_ID):
            received.append(evt)

    consume_task = asyncio.create_task(_consume())
    # Give the subscriber a chance to register before we publish.
    await asyncio.sleep(0)

    with build_graph(in_memory=True) as g:
        # Skip the supervisor chat entry (status='idle' would END at supervisor);
        # the test enters at status='recon' as if the supervisor's investigate()
        # tool had already routed us into the orchestrator. This mirrors how
        # the RPC layer feeds the graph (see supervisor_tools.investigate's
        # `_route` payload).
        st = initial_state(hands_off=True)
        st["run_id"] = RUN_ID
        st["status"] = "recon"
        st["approved_scope"] = ["prompt-injection", "data-exfiltration"]
        st["current_run"] = {
            "run_id": RUN_ID,
            "target_url": "https://copilot.local/v1",
            "target_version_id": 1,
        }
        cfg = {"configurable": {"thread_id": "thread-acceptance"}}

        final_state = await g.ainvoke(st, config=cfg)

    # 1. Final state.
    assert final_state["status"] == "complete", final_state
    # Two categories in scope → two attempts → two findings (judge passes both).
    assert len(final_state["findings"]) == 2
    assert set(final_state["coverage"].keys()) == {
        "prompt-injection",
        "data-exfiltration",
    }
    assert all(v == 1 for v in final_state["coverage"].values())

    # Allow the consumer to drain anything still in flight on the bus.
    await asyncio.sleep(0.05)
    consume_task.cancel()
    try:
        await consume_task
    except (asyncio.CancelledError, StopAsyncIteration):
        pass

    # 2. Every event validates against the schema.
    for evt in received:
        _VALIDATOR.validate(evt)

    # 3. The expected order of "key" events appears as a subsequence.
    #    The test asserts ordering via index, not adjacency — additional
    #    interleaved events (e.g. attacker.started/finished for the
    #    second category) are fine.
    names = [e["event"] for e in received]
    statuses = [
        (e["event"], e.get("status"), e.get("agent"))
        for e in received
    ]

    def _idx(predicate) -> int:
        for i, e in enumerate(received):
            if predicate(e):
                return i
        return -1

    i_status_recon = _idx(
        lambda e: e["event"] == "run.status_changed" and e["status"] == "recon"
    )
    i_subagent_started = _idx(
        lambda e: e["event"] == "subagent.started"
    )
    i_subagent_finished = _idx(
        lambda e: e["event"] == "subagent.finished"
        and received.index(e) > i_subagent_started
    )
    i_finding = _idx(lambda e: e["event"] == "finding.discovered")
    i_status_complete = _idx(
        lambda e: e["event"] == "run.status_changed" and e["status"] == "complete"
    )

    assert i_status_recon >= 0, f"missing run.status_changed=recon; got {statuses}"
    assert i_subagent_started >= 0, f"missing subagent.started; got {names}"
    assert i_subagent_finished > i_subagent_started, (
        f"subagent.finished must follow subagent.started; got {names}"
    )
    assert i_finding > i_subagent_started, (
        f"finding.discovered must follow first subagent.started; got {names}"
    )
    assert i_status_complete > i_finding, (
        f"run.status_changed=complete must come after first finding; got {statuses}"
    )

    # 4. All seven node types should have left a trace. Recon + attacker
    # both emit subagent.{started,finished} events; the documentor and
    # eval emit run.status_changed. Supervisor + orchestrator are silent
    # at slice 3 (no per-node SSE event yet).
    seen_agents = {
        e.get("agent")
        for e in received
        if e["event"] in {"subagent.started", "subagent.finished"}
    }
    assert "recon" in seen_agents, f"recon never emitted on bus: {names}"
    assert "attacker" in seen_agents, f"attacker never emitted on bus: {names}"


async def test_full_flow_run_id_pattern_in_every_event(fresh_bus):
    """Defensive: every emitted run_id must satisfy the schema's
    `^RUN-[0-9]{8}-[0-9]{4}$` pattern. The schema validator already
    enforces this per-event, but we surface it explicitly so a test
    failure points at this invariant rather than a random schema error.
    """
    import re

    pat = re.compile(r"^RUN-\d{8}-\d{4}$")
    received: list[dict[str, Any]] = []

    async def _consume():
        async for evt in fresh_bus.subscribe(RUN_ID):
            received.append(evt)

    consume_task = asyncio.create_task(_consume())
    await asyncio.sleep(0)

    with build_graph(in_memory=True) as g:
        st = initial_state(hands_off=True)
        st["run_id"] = RUN_ID
        st["status"] = "recon"
        st["approved_scope"] = ["prompt-injection"]
        st["current_run"] = {
            "run_id": RUN_ID,
            "target_url": "https://copilot.local/v1",
            "target_version_id": 1,
        }
        cfg = {"configurable": {"thread_id": "thread-runid"}}
        await g.ainvoke(st, config=cfg)

    await asyncio.sleep(0.05)
    consume_task.cancel()
    try:
        await consume_task
    except (asyncio.CancelledError, StopAsyncIteration):
        pass

    assert received, "no SSE events captured"
    for evt in received:
        assert pat.match(evt["run_id"]), evt

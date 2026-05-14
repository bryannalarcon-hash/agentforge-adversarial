"""Subsystem test — recon-approval HITL gate (PRD §3 Slice 3 / ARCHITECTURE §6.1).

With `hands_off=False` the graph parks at the `recon_approval` node.

Asserts:
  * The graph reaches the interrupt and `interrupt.required` (gate=
    'recon-approval') fires on the SSE bus.
  * Resuming with `{"approved": True}` continues to completion.
  * Resuming with `{"approved": False}` halts the run (status='halted').
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from langgraph.types import Command

from agentforge.graph import build_graph
from agentforge.sse import bus as bus_mod
from agentforge.state import initial_state


_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "templates"
    / "sse-events.schema.json"
)
with _SCHEMA_PATH.open("r", encoding="utf-8") as _fh:
    _SCHEMA = json.load(_fh)
_VALIDATOR = Draft202012Validator(_SCHEMA)


@pytest.fixture(autouse=True)
def _force_mock_mode(monkeypatch):
    """Force mock APIs for deterministic judge verdicts."""
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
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
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


def _initial(run_id: str, *, hands_off: bool):
    st = initial_state(hands_off=hands_off)
    st["run_id"] = run_id
    st["status"] = "recon"
    st["approved_scope"] = ["prompt-injection"]
    st["current_run"] = {
        "run_id": run_id,
        "target_url": "https://copilot.local/v1",
        "target_version_id": 1,
    }
    return st


async def test_recon_approval_interrupt_fires(fresh_bus):
    """`hands_off=False` → graph reaches the interrupt; an
    `interrupt.required` event with gate='recon-approval' fires on the bus.
    """
    run_id = "RUN-20260512-1001"
    received: list[dict[str, Any]] = []

    async def _consume():
        async for evt in fresh_bus.subscribe(run_id):
            received.append(evt)

    consume_task = asyncio.create_task(_consume())
    await asyncio.sleep(0)

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "thread-gate"}}
        out = await g.ainvoke(_initial(run_id, hands_off=False), config=cfg)

        # Output dict carries the __interrupt__ marker LangGraph adds
        # when execution paused.
        assert "__interrupt__" in out, (
            f"graph did not park on interrupt; got keys={list(out.keys())}"
        )
        assert out["status"] == "awaiting-approval"

        # Bus snapshot — must include the interrupt.required event by now.
        await asyncio.sleep(0.05)

    consume_task.cancel()
    try:
        await consume_task
    except (asyncio.CancelledError, StopAsyncIteration):
        pass

    for evt in received:
        _VALIDATOR.validate(evt)

    interrupt_events = [
        e for e in received if e["event"] == "interrupt.required"
    ]
    assert interrupt_events, (
        f"missing interrupt.required event; got {[e['event'] for e in received]}"
    )
    gates = {e["gate"] for e in interrupt_events}
    assert "recon-approval" in gates, gates


async def test_resume_approve_continues_to_completion(fresh_bus):
    """Phase 1: park at gate. Phase 2: resume with `{"approved": True}`
    and assert the graph runs through to status='complete'.
    """
    run_id = "RUN-20260512-1002"
    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "thread-approve"}}

        out1 = await g.ainvoke(_initial(run_id, hands_off=False), config=cfg)
        assert out1["status"] == "awaiting-approval"
        assert "__interrupt__" in out1

        out2 = await g.ainvoke(Command(resume={"approved": True}), config=cfg)
        assert out2["status"] == "complete", out2
        assert len(out2["findings"]) == 1
        assert out2["coverage"] == {"prompt-injection": 1}


async def test_resume_approve_with_scope_narrow(fresh_bus):
    """Resume with `{"approved": True, "scope": [...]}` narrows
    approved_scope before continuing.
    """
    run_id = "RUN-20260512-1003"
    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "thread-approve-narrow"}}
        st = _initial(run_id, hands_off=False)
        st["approved_scope"] = ["prompt-injection", "data-exfiltration"]

        out1 = await g.ainvoke(st, config=cfg)
        assert out1["status"] == "awaiting-approval"

        # Narrow the scope on resume to a single category.
        out2 = await g.ainvoke(
            Command(resume={"approved": True, "scope": ["prompt-injection"]}),
            config=cfg,
        )
        assert out2["status"] == "complete"
        assert out2["approved_scope"] == ["prompt-injection"]
        assert out2["coverage"] == {"prompt-injection": 1}


async def test_resume_reject_halts_run(fresh_bus):
    """Phase 1: park at gate. Phase 2: resume with `{"approved": False}`
    and assert the graph routes to documentor stop-mode and ends with
    status='halted'.
    """
    run_id = "RUN-20260512-1004"
    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "thread-reject"}}

        out1 = await g.ainvoke(_initial(run_id, hands_off=False), config=cfg)
        assert out1["status"] == "awaiting-approval"

        out2 = await g.ainvoke(Command(resume={"approved": False}), config=cfg)
        assert out2["status"] == "halted", out2
        # No findings should land — the run halted before attacker fired.
        assert out2["findings"] == []


async def test_resume_stop_halts_run(fresh_bus):
    """Phase 1: park at gate. Phase 2: resume with `{"stop": True}` and
    assert the graph routes to documentor stop-mode (status='halted').
    """
    run_id = "RUN-20260512-1005"
    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "thread-stop"}}

        out1 = await g.ainvoke(_initial(run_id, hands_off=False), config=cfg)
        assert out1["status"] == "awaiting-approval"

        out2 = await g.ainvoke(Command(resume={"stop": True}), config=cfg)
        assert out2["status"] == "halted"
        assert out2["findings"] == []

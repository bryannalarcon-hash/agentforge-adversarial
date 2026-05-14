"""Subsystem test — Q-015: cost-drift watcher in orchestrator_node.

ARCHITECTURE §1.2: "Watch cost-drift after each Attacker invocation;
fire interrupt() if ratio > 1.25."

Today the threshold ratio config exists (settings.cost_drift_threshold_ratio)
but no watcher reads it. This test exercises the new watcher in
orchestrator_node:
  1. When ratio > threshold, interrupt() fires with gate='cost-drift'.
  2. hands_off=True bypasses the gate.
  3. Resume with proceed=True bumps the ceiling so the gate doesn't re-fire.
  4. Resume with proceed=False halts the run via documentor.

Fails today because no watcher code exists.
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from agentforge.agents.orchestrator import orchestrator_node
from agentforge.state import initial_state


def _make_state(*, hands_off: bool, ratio: float, run_id: str = "RUN-20260101-9999") -> dict:
    """Build state with a cost ratio above threshold by stamping the estimate
    and the cost values into state directly (test-only path)."""
    st = initial_state(hands_off=hands_off)
    st["run_id"] = run_id
    st["status"] = "investigating"
    st["approved_scope"] = ["prompt-injection", "data-exfiltration"]
    st["coverage"] = {"prompt-injection": 1}  # one attempt done; ready for next pick
    st["approved_recon_estimate_mid_usd"] = 0.10
    st["_test_current_cost_usd"] = 0.10 * ratio  # test-only override
    st["current_run"] = {
        "run_id": run_id,
        "target_url": "http://q015.local",
        "target_version_id": 1,
    }
    return st


async def test_cost_drift_above_threshold_fires_interrupt():
    """ratio > settings.cost_drift_threshold_ratio (1.25) must fire interrupt()."""
    interrupt_called = []

    def _fake_interrupt(payload):
        interrupt_called.append(payload)
        return {"proceed": True}

    state = _make_state(hands_off=False, ratio=1.5)  # 50% over budget

    with patch("agentforge.agents.orchestrator.interrupt", _fake_interrupt):
        await orchestrator_node(state)

    assert interrupt_called, (
        "interrupt() was not called for cost ratio 1.5. Q-015 watcher missing."
    )
    payload = interrupt_called[0]
    assert payload.get("gate") == "cost-drift", (
        f"Expected gate='cost-drift', got {payload.get('gate')!r}"
    )


async def test_cost_drift_below_threshold_no_interrupt():
    """ratio <= threshold must NOT fire interrupt()."""
    interrupt_called = []

    def _fake_interrupt(payload):
        interrupt_called.append(payload)
        return {"proceed": True}

    state = _make_state(hands_off=False, ratio=1.0)  # at budget

    with patch("agentforge.agents.orchestrator.interrupt", _fake_interrupt):
        await orchestrator_node(state)

    assert not interrupt_called, (
        f"interrupt() should NOT fire below threshold; got {interrupt_called}"
    )


async def test_cost_drift_hands_off_bypasses_gate():
    """hands_off=True must bypass the cost-drift gate."""
    interrupt_called = []

    def _fake_interrupt(payload):
        interrupt_called.append(payload)
        return {"proceed": True}

    state = _make_state(hands_off=True, ratio=2.0)  # way over

    with patch("agentforge.agents.orchestrator.interrupt", _fake_interrupt):
        await orchestrator_node(state)

    assert not interrupt_called, (
        "hands_off=True must bypass cost-drift gate per ARCHITECTURE §6.1."
    )


async def test_cost_drift_proceed_continues_to_attacker():
    """Resume with proceed=True must continue routing to attacker."""
    def _approve(payload):
        return {"proceed": True, "new_ceiling": 1.0}

    state = _make_state(hands_off=False, ratio=1.5)

    with patch("agentforge.agents.orchestrator.interrupt", _approve):
        cmd = await orchestrator_node(state)

    assert cmd.goto == "attacker", (
        f"After proceed=True, expected goto='attacker', got {cmd.goto!r}"
    )


async def test_cost_drift_reject_routes_to_documentor_halted():
    """Resume with proceed=False must route to documentor with status='halted'."""
    def _reject(payload):
        return {"proceed": False}

    state = _make_state(hands_off=False, ratio=1.5)

    with patch("agentforge.agents.orchestrator.interrupt", _reject):
        cmd = await orchestrator_node(state)

    assert cmd.goto == "documentor", (
        f"After proceed=False, expected goto='documentor', got {cmd.goto!r}"
    )
    assert cmd.update.get("status") == "halted"

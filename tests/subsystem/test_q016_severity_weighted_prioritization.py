"""Subsystem test — Q-016: severity-weighted orchestrator prioritization.

ARCHITECTURE §1.2: pick category with `severity_weight × coverage_gap × estimated_signal`
highest. Today the orchestrator is a round-robin placeholder.

After the fix:
1. severity-weights YAML loaded at templates/severity-weights.yaml.
2. _prioritize_next() picks the highest-product category subject to scope.
3. Cold-start (no findings): formula collapses to severity × coverage_gap.
4. data-exfiltration (highest severity weight 1.00) is picked first when
   coverage is empty for all scope categories.

Fails today because _next_uncovered uses lowest-coverage round-robin only.
"""

from __future__ import annotations

from pathlib import Path

import pytest


def test_severity_weights_yaml_exists():
    """The new templates/severity-weights.yaml must exist with the §3 weights."""
    weights_path = Path(__file__).resolve().parent.parent.parent / "templates" / "severity-weights.yaml"
    assert weights_path.exists(), (
        f"{weights_path} not found. Q-016 fix not applied."
    )

    import yaml
    weights = yaml.safe_load(weights_path.read_text())
    assert isinstance(weights, dict), "severity-weights.yaml must be a flat dict"
    # The 6 attack categories, all between 0 and 1.
    expected = {
        "data-exfiltration", "identity-role", "tool-misuse",
        "prompt-injection", "state-corruption", "denial-of-service",
    }
    assert set(weights.keys()) >= expected, (
        f"Missing categories: {expected - set(weights.keys())}"
    )
    for cat, w in weights.items():
        assert 0.0 < float(w) <= 1.0, f"Weight for {cat} out of range: {w}"


def test_data_exfil_picked_first_in_cold_start():
    """With empty coverage for all categories, data-exfiltration (highest severity
    weight 1.00) must be picked first."""
    from agentforge.agents.orchestrator import _prioritize_next

    scope = [
        "prompt-injection", "data-exfiltration", "tool-misuse",
        "identity-role", "state-corruption", "denial-of-service",
    ]
    coverage: dict[str, int] = {}  # cold start

    pick = _prioritize_next(scope, coverage)
    assert pick == "data-exfiltration", (
        f"Cold-start pick should be data-exfiltration (severity 1.00), got {pick!r}"
    )


def test_picker_respects_scope_filter():
    """_prioritize_next must only pick from the scope list (not all categories)."""
    from agentforge.agents.orchestrator import _prioritize_next

    scope = ["prompt-injection", "denial-of-service"]
    coverage: dict[str, int] = {}

    pick = _prioritize_next(scope, coverage)
    assert pick in scope, f"Picked {pick!r} not in scope {scope}"
    # Of the two, prompt-injection has higher severity (0.75 vs 0.40).
    assert pick == "prompt-injection"


def test_picker_returns_none_when_scope_empty():
    """Empty scope must return None (no category to pick)."""
    from agentforge.agents.orchestrator import _prioritize_next

    pick = _prioritize_next([], {})
    assert pick is None


def test_higher_coverage_reduces_pick_priority():
    """When data-exfil has higher coverage than identity-role, identity-role
    should win (coverage_gap reduces data-exfil's product below identity-role's)."""
    from agentforge.agents.orchestrator import _prioritize_next

    scope = ["data-exfiltration", "identity-role"]
    # Saturate data-exfiltration so its coverage_gap drops to 0; identity-role
    # has full gap remaining → wins.
    coverage = {"data-exfiltration": 100, "identity-role": 0}

    pick = _prioritize_next(scope, coverage)
    assert pick == "identity-role", (
        f"Expected identity-role to win (data-exfil saturated), got {pick!r}"
    )


def test_orchestrator_node_uses_prioritized_pick(repos):
    """orchestrator_node must route to attacker with the prioritized target."""
    import asyncio
    from agentforge.agents.orchestrator import orchestrator_node
    from agentforge.state import initial_state

    st = initial_state(hands_off=True)
    st["run_id"] = "RUN-20260101-9999"
    st["status"] = "approved"
    st["approved_scope"] = [
        "prompt-injection", "data-exfiltration", "tool-misuse",
    ]
    st["coverage"] = {}

    cmd = asyncio.run(orchestrator_node(st))
    assert cmd.goto == "attacker"
    # data-exfiltration has the highest severity weight (1.00).
    assert cmd.update["next_target"] == "data-exfiltration", (
        f"Expected data-exfiltration to be next_target, got {cmd.update.get('next_target')!r}"
    )

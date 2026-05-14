"""Subsystem test — Q-014: Langfuse span emission from agent nodes.

ARCHITECTURE §3 says all 7 agents emit spans to Langfuse. Today the SDK
is initialized but no agent calls trace()/span(). This test:
  1. agent_span() helper exists in agentforge/clients/langfuse_client.
  2. orchestrator_node emits a span when invoked.
  3. The mock Langfuse captures the span (asserted via _TRACES list).

Wires for other 6 agents are tracked as Q-014a follow-ups; this commit
ships the helper + first wire to demonstrate the pattern.

Fails today because the helper doesn't exist.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _force_mock_mode(monkeypatch):
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    import sys
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass
    # Reset captured traces.
    from agentforge.mocks import mock_langfuse as ml
    ml._TRACES.clear()
    yield
    cfg_mod.get_settings.cache_clear()


def test_agent_span_helper_exists():
    """The agent_span() context manager must be exported."""
    from agentforge.clients import langfuse_client as lf_mod
    assert hasattr(lf_mod, "agent_span"), (
        "agent_span helper missing from agentforge.clients.langfuse_client. "
        "Q-014 fix not applied."
    )


def test_agent_span_records_trace_in_mock_langfuse():
    """Calling agent_span() must add a trace to the mock Langfuse store."""
    from agentforge.clients.langfuse_client import agent_span
    from agentforge.mocks import mock_langfuse as ml

    initial_count = len(ml._TRACES)

    with agent_span(agent_name="recon", run_id="RUN-20260101-0001", status_in="recon"):
        pass

    assert len(ml._TRACES) == initial_count + 1, (
        f"Expected one new trace, got {len(ml._TRACES) - initial_count}"
    )
    trace = ml._TRACES[-1]
    assert trace.get("name") == "recon"
    assert trace.get("session_id") == "RUN-20260101-0001"


def test_orchestrator_node_emits_span():
    """orchestrator_node must emit a span via agent_span()."""
    import asyncio
    from agentforge.agents.orchestrator import orchestrator_node
    from agentforge.state import initial_state
    from agentforge.mocks import mock_langfuse as ml

    initial_count = len(ml._TRACES)

    st = initial_state(hands_off=True)
    st["run_id"] = "RUN-20260101-9999"
    st["status"] = "approved"
    st["approved_scope"] = ["prompt-injection"]
    st["coverage"] = {}

    asyncio.run(orchestrator_node(st))

    assert len(ml._TRACES) > initial_count, (
        "orchestrator_node did not emit a Langfuse trace. "
        "Wire-up to agent_span() missing."
    )
    last = ml._TRACES[-1]
    assert last.get("name") == "orchestrator", (
        f"Trace name should be 'orchestrator', got {last.get('name')!r}"
    )


def test_agent_span_no_op_when_run_id_unset():
    """agent_span() with no run_id must be a no-op (don't pollute traces with
    chat-only / stub state)."""
    from agentforge.clients.langfuse_client import agent_span
    from agentforge.mocks import mock_langfuse as ml

    initial_count = len(ml._TRACES)

    with agent_span(agent_name="supervisor", run_id=None):
        pass

    assert len(ml._TRACES) == initial_count, (
        "agent_span() must not record a trace when run_id is None"
    )

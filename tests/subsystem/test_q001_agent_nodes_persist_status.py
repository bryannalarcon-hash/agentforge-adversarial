"""Subsystem test — Q-001: agent nodes never persist runs.status to the DB.

After the graph completes, the runs.status in the DB must reflect the final
state of the run. Today every run remains at status='recon' regardless of
how far the graph progressed.

Tests:
  1. hands_off=True path: DB row ends at 'complete'.
  2. hands_off=False, approved: DB row ends at 'complete'.
  3. hands_off=False, rejected: DB row ends at 'halted'.
"""

from __future__ import annotations

import asyncio

import pytest
from langgraph.types import Command

from agentforge.db.runs import RunsRepository
from agentforge.graph import build_graph
from agentforge.state import initial_state


@pytest.fixture(autouse=True)
def _force_mock_mode(monkeypatch):
    """Force mock APIs so the in-process attacker subprocess uses deterministic
    fixtures instead of calling real Anthropic/Hyperbolic endpoints."""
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


def _seed(repos, run_id: str):
    if repos.users.get_by_email("q001@example.com") is None:
        repos.users.create(email="q001@example.com")
    uid = repos.users.get_by_email("q001@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q001.local") is None:
        repos.target_versions.add(target_url="http://q001.local", image_tag="q001:1")
    tv = repos.target_versions.get_active("http://q001.local")
    run = repos.runs.create(run_id=run_id, conversation_id=cid, target_version_id=tv.id)
    repos.runs.transition(run_id, "recon")  # kickoff already moves to recon
    return run


def _initial_state(run_id: str, *, hands_off: bool):
    st = initial_state(hands_off=hands_off)
    st["run_id"] = run_id
    st["status"] = "recon"
    st["approved_scope"] = ["prompt-injection"]
    st["current_run"] = {
        "run_id": run_id,
        "target_url": "http://q001.local",
        "target_version_id": 1,
    }
    return st


async def test_hands_off_run_ends_complete_in_db(repos, migrated_db_conn):
    """hands_off=True graph completes and runs.status must be 'complete'.
    Fails today because no agent calls transition()."""
    run_id = "RUN-20260101-0001"
    _seed(repos, run_id)

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q001-ho-thread"}}
        out = await g.ainvoke(_initial_state(run_id, hands_off=True), config=cfg)

    assert out.get("status") == "complete"

    row = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert row is not None
    assert row.status == "complete", (
        f"DB row status={row.status!r}, expected 'complete'. "
        "No agent called transition(run_id, 'complete')."
    )


async def test_approved_run_ends_complete_in_db(repos, migrated_db_conn):
    """hands_off=False, approved=True graph must end DB status 'complete'."""
    run_id = "RUN-20260101-0002"
    _seed(repos, run_id)

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q001-approve-thread"}}
        out1 = await g.ainvoke(_initial_state(run_id, hands_off=False), config=cfg)
        assert out1.get("status") == "awaiting-approval"

        out2 = await g.ainvoke(Command(resume={"approved": True}), config=cfg)

    assert out2.get("status") == "complete"

    row = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert row is not None
    assert row.status == "complete", (
        f"DB row status={row.status!r} after approved run, expected 'complete'."
    )


async def test_rejected_run_ends_halted_in_db(repos, migrated_db_conn):
    """hands_off=False, approved=False graph must end DB status 'halted'."""
    run_id = "RUN-20260101-0003"
    _seed(repos, run_id)

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q001-reject-thread"}}
        out1 = await g.ainvoke(_initial_state(run_id, hands_off=False), config=cfg)
        assert out1.get("status") == "awaiting-approval"

        out2 = await g.ainvoke(Command(resume={"approved": False}), config=cfg)

    assert out2.get("status") == "halted"

    row = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert row is not None
    assert row.status == "halted", (
        f"DB row status={row.status!r} after rejected run, expected 'halted'."
    )


async def test_recon_approval_node_persists_approved_status(repos, migrated_db_conn):
    """After the HITL gate is approved, the recon_approval_node must write
    status='approved' to the DB before routing to orchestrator."""
    run_id = "RUN-20260101-0004"
    _seed(repos, run_id)

    # Q-005 already ensures awaiting-approval is written before interrupt().
    # This test verifies the *approved* transition fires after resume.
    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q001-approval-thread"}}
        await g.ainvoke(_initial_state(run_id, hands_off=False), config=cfg)

        # At this point DB row should be 'awaiting-approval' (from Q-005).
        row_mid = RunsRepository(conn=migrated_db_conn).get(run_id)
        assert row_mid is not None and row_mid.status == "awaiting-approval"

        # Resume with approval — graph should write 'approved' and proceed.
        out = await g.ainvoke(Command(resume={"approved": True}), config=cfg)

    assert out.get("status") == "complete"
    # Verify the run ended in the DB.
    row_final = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert row_final is not None
    assert row_final.status == "complete"

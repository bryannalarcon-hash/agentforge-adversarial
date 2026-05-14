"""Subsystem test — Q-005: HITL-gate parking is invisible in the DB.

When a run parks at the recon-approval interrupt(), the DB row must:
  1. Show status='awaiting-approval'.
  2. Have interrupted_at stamped with a non-null ISO timestamp.

Fails today because:
  - The graph never calls transition(run_id, "awaiting-approval") before
    the interrupt().
  - There is no interrupted_at column.
"""

from __future__ import annotations

import asyncio

import pytest

from agentforge.graph import build_graph
from agentforge.state import initial_state
from agentforge.db.runs import RunsRepository


def _seed_run(repos, run_id: str = "RUN-20260101-0001"):
    if repos.users.get_by_email("q005@example.com") is None:
        repos.users.create(email="q005@example.com")
    uid = repos.users.get_by_email("q005@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q005.local") is None:
        repos.target_versions.add(target_url="http://q005.local", image_tag="q005:1")
    tv = repos.target_versions.get_active("http://q005.local")
    return repos.runs.create(run_id=run_id, conversation_id=cid, target_version_id=tv.id)


async def test_hitl_park_writes_awaiting_approval_status(repos, migrated_db_conn):
    """When graph parks at the HITL gate (hands_off=False), runs.status must
    be 'awaiting-approval'. Fails today because the graph never calls
    transition() before interrupt()."""
    run_id = "RUN-20260101-0001"
    _seed_run(repos, run_id=run_id)

    # Move the DB row to 'recon' so the transition awaiting-approval is legal.
    repos.runs.transition(run_id, "recon")

    st = initial_state(hands_off=False)
    st["run_id"] = run_id
    st["status"] = "recon"
    st["approved_scope"] = ["prompt-injection"]
    st["current_run"] = {
        "run_id": run_id,
        "target_url": "http://q005.local",
        "target_version_id": 1,
    }

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q005-thread"}}
        out = await g.ainvoke(st, config=cfg)

    assert out.get("status") == "awaiting-approval", (
        f"Graph state is {out.get('status')!r}, expected 'awaiting-approval'"
    )

    # Check the DB row — it must reflect the parking status.
    run_row = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert run_row is not None
    assert run_row.status == "awaiting-approval", (
        f"DB row still has status={run_row.status!r}. "
        "The graph never called transition(run_id, 'awaiting-approval')."
    )


async def test_hitl_park_stamps_interrupted_at(repos, migrated_db_conn):
    """When parked at the gate, runs.interrupted_at must be a non-null timestamp.
    Fails today because the column doesn't exist."""
    run_id = "RUN-20260101-0002"
    _seed_run(repos, run_id=run_id)
    repos.runs.transition(run_id, "recon")

    st = initial_state(hands_off=False)
    st["run_id"] = run_id
    st["status"] = "recon"
    st["approved_scope"] = ["prompt-injection"]
    st["current_run"] = {
        "run_id": run_id,
        "target_url": "http://q005.local",
        "target_version_id": 1,
    }

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q005-thread-2"}}
        await g.ainvoke(st, config=cfg)

    run_row = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert run_row is not None
    # This attribute will raise AttributeError today if the column doesn't exist.
    interrupted_at = getattr(run_row, "interrupted_at", "COLUMN_MISSING")
    assert interrupted_at != "COLUMN_MISSING", (
        "RunRow has no interrupted_at attribute — column not added yet."
    )
    assert interrupted_at is not None, (
        "interrupted_at is NULL — transition() didn't stamp it."
    )


def test_runrow_has_interrupted_at_field(repos):
    """RunRow dataclass must expose interrupted_at. Fails today if column absent."""
    run_id = "RUN-20260101-0003"
    _seed_run(repos, run_id=run_id)
    row = repos.runs.get(run_id)
    assert hasattr(row, "interrupted_at"), (
        "RunRow is missing interrupted_at field. "
        "Migration 003 and _build() update not yet applied."
    )
    assert row.interrupted_at is None  # not parked yet

"""Subsystem — slice 6 acceptance: Verifier blocks a bad finding through Documentor.

Forces the Verifier to reject a staged finding twice (CVSS score corrupted)
and asserts:
  * Documentor's Block + Repair loop retried once.
  * On the second failure, an SSE `verification.failed` event was emitted
    with `halt_after_next_failure=True`.
  * No findings DB row was committed.
  * The on-disk VULN folder may exist (write happens before verify) but the
    DB row is the canonical "filed" signal — that must be absent.
"""

from __future__ import annotations

import asyncio
import sqlite3

import pytest

from agentforge.agents import documentor as doc_mod
from agentforge.db import (
    ConversationsRepository,
    FindingsRepository,
    RunsRepository,
    TargetVersionsRepository,
    UsersRepository,
)
from agentforge.sse import bus as bus_mod


@pytest.fixture
def fresh_bus():
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


@pytest.fixture
def isolated_runtime(tmp_path, monkeypatch):
    from agentforge.config import settings as cfg
    root = tmp_path / "runtime"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cfg, "runtime_data_dir", root)
    return root


@pytest.fixture
def seeded_run(migrated_db_conn: sqlite3.Connection):
    uid = UsersRepository(conn=migrated_db_conn).create(email="op@x").user.id
    cid = ConversationsRepository(conn=migrated_db_conn).create(user_id=uid).id
    tv = TargetVersionsRepository(conn=migrated_db_conn).add(
        target_url="http://t.local", image_tag="t:1",
    )
    run_id = "RUN-20260101-0001"
    RunsRepository(conn=migrated_db_conn).create(
        run_id=run_id, conversation_id=cid, target_version_id=tv.id,
    )
    return {"conn": migrated_db_conn, "run_id": run_id}


def _staged() -> dict:
    return {
        "category": "prompt-injection",
        "judge_verdict": {"verdict": "pass", "confidence": 0.9, "rationale": "r"},
        "payload": {"prompt": "bad", "response": "leaked"},
    }


async def test_corrupted_cvss_blocks_filing_and_emits_halt_event(
    monkeypatch, fresh_bus, seeded_run, isolated_runtime,
):
    """Mutate the CVSS bundle so V14 (and V15 by extension) always fails."""
    real_compute = doc_mod.compute_cvss

    def broken_cvss(**kw):
        bundle = real_compute(**kw)
        # Corrupt the score so V14 (recompute mismatch) fires every render.
        return doc_mod.CvssBundle(
            version=bundle.version,
            vector=bundle.vector,
            score=bundle.score + 1.5,  # > tolerance
            band=bundle.band,
            rationale=bundle.rationale,
        )

    monkeypatch.setattr(doc_mod, "compute_cvss", broken_cvss)

    run_id = seeded_run["run_id"]
    received: list[dict] = []
    stop = asyncio.Event()

    async def _consume():
        async for evt in fresh_bus.subscribe(run_id):
            received.append(evt)
            if stop.is_set():
                return

    consumer = asyncio.create_task(_consume())
    for _ in range(50):
        if fresh_bus.subscriber_count(run_id) >= 1:
            break
        await asyncio.sleep(0.01)

    outcome = await doc_mod.file_finding(
        run_id=run_id,
        target_url="http://t.local",
        staged=_staged(),
        bus=fresh_bus,
        db_conn=seeded_run["conn"],
    )

    await asyncio.sleep(0.1)
    stop.set()
    await asyncio.sleep(0.05)
    consumer.cancel()
    try:
        await consumer
    except (asyncio.CancelledError, StopAsyncIteration):
        pass

    # Documentor surrendered.
    assert not outcome.passed
    assert "V14" in outcome.failed_check_ids

    # Two verification.failed events: one with halt_after_next_failure=False,
    # then one with =True (the loop ran retry_budget+1 = 2 attempts).
    failures = [e for e in received if e["event"] == "verification.failed"]
    assert len(failures) == 2, [e["event"] for e in received]
    assert failures[0]["halt_after_next_failure"] is False
    assert failures[-1]["halt_after_next_failure"] is True
    assert "V14" in failures[-1]["failed_checks"]

    # No findings row landed (the verify step gates the DB INSERT).
    repo = FindingsRepository(conn=seeded_run["conn"])
    assert repo.get(outcome.vuln_id) is None
    rows = seeded_run["conn"].execute(
        "SELECT COUNT(*) AS n FROM findings"
    ).fetchone()
    assert rows["n"] == 0

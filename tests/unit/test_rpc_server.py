"""Unit tests for `agentforge.rpc.server` — slice-3 FastAPI surface.

Coverage:
  * POST /api/internal/cost — body roundtrips into LedgerRepository.append.
  * GET  /api/internal/threat-rag — returns the slice-3 stub (chunks=[]).
  * POST /api/runs/:id/stop — 401 without X-User-Id; success with the
    header (and emits an interrupt.required SSE event with gate=punt).
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from agentforge.db.cost_ledger import LedgerRepository
from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    """A fresh TestClient bound to a fresh app per test, with the
    per-test migrated DB live behind the repos.
    """
    app = build_app()
    with TestClient(app) as c:
        yield c


@pytest.fixture
def fresh_bus():
    """Replace the SSE bus singleton with a fresh instance per test."""
    from agentforge.sse import bus as bus_mod

    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


# ─── POST /api/internal/cost ─────────────────────────────────────────────


def test_post_cost_writes_ledger_row(client, migrated_db_conn):
    body = {
        "agent": "recon",
        "operation": "llm.call",
        "tokens_in": 100,
        "tokens_out": 50,
        "cost_usd": 0.012,
    }
    resp = client.post("/api/internal/cost", json=body)
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload["ok"] is True
    assert isinstance(payload["ledger_id"], int)

    # Verify row landed via a separate repo on the same migrated DB.
    repo = LedgerRepository(conn=migrated_db_conn)
    rows = migrated_db_conn.execute(
        "SELECT id, agent_type, operation, tokens_in, tokens_out, cost_usd "
        "FROM cost_ledger WHERE id = ?",
        (payload["ledger_id"],),
    ).fetchall()
    assert len(rows) == 1
    row = rows[0]
    assert row["agent_type"] == "recon"
    assert row["operation"] == "llm.call"
    assert row["tokens_in"] == 100
    assert row["tokens_out"] == 50
    assert float(row["cost_usd"]) == pytest.approx(0.012)


def test_post_cost_minimal_body(client):
    """`cost_usd` is the only required numeric field; everything else has defaults."""
    body = {"agent": "judge", "cost_usd": 0.0}
    resp = client.post("/api/internal/cost", json=body)
    assert resp.status_code == 200, resp.text
    assert resp.json()["ok"] is True


def test_post_cost_rejects_missing_required_field(client):
    """Pydantic should 422 when required fields (agent, cost_usd) are missing."""
    resp = client.post("/api/internal/cost", json={"tokens_in": 5})
    assert resp.status_code == 422


# ─── GET /api/internal/threat-rag ───────────────────────────────────────


def test_get_threat_rag_returns_empty_chunks(client):
    resp = client.get(
        "/api/internal/threat-rag",
        params={"query": "test injection", "top_k": 5},
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["chunks"] == []
    assert payload["query"] == "test injection"
    assert payload["top_k"] == 5
    assert "stub" in payload["note"]


def test_get_threat_rag_requires_query_param(client):
    """`query` is `Query(...)` — missing it must 422."""
    resp = client.get("/api/internal/threat-rag")
    assert resp.status_code == 422


# ─── POST /api/runs/:id/stop — auth gating ──────────────────────────────


def test_stop_run_without_auth_returns_401(client, fresh_bus):
    resp = client.post("/api/runs/RUN-20260101-0001/stop")
    assert resp.status_code == 401
    detail = resp.json()["detail"]
    assert "X-User-Id" in detail or "missing" in detail.lower()


def test_stop_run_with_auth_returns_200_and_emits_interrupt(
    client, fresh_bus
):
    """With the X-User-Id header, the endpoint succeeds AND emits an
    `interrupt.required` event with gate=punt onto the bus.
    """
    run_id = "RUN-20260101-0007"
    received: list[dict] = []

    async def _capture():
        async for evt in fresh_bus.subscribe(run_id):
            received.append(evt)
            return

    # Subscribe in a background loop so the publish has somewhere to go.
    loop = asyncio.new_event_loop()

    async def _scenario():
        sub_task = asyncio.create_task(_capture())
        await asyncio.sleep(0)
        # Now do the request from the same loop.
        resp = client.post(
            f"/api/runs/{run_id}/stop", headers={"X-User-Id": "alice"}
        )
        assert resp.status_code == 200, resp.text
        payload = resp.json()
        assert payload == {
            "ok": True,
            "run_id": run_id,
            "stop_requested": True,
        }
        # Give the bus dispatch a turn.
        await asyncio.wait_for(sub_task, timeout=2.0)

    try:
        loop.run_until_complete(_scenario())
    finally:
        loop.close()

    assert len(received) == 1
    evt = received[0]
    assert evt["event"] == "interrupt.required"
    assert evt["gate"] == "punt"
    assert evt["run_id"] == run_id
    assert evt["payload"]["reason"] == "user_stopped"
    assert evt["payload"]["by"] == "alice"


# ─── POST /api/conversations/:id/resume — auth gating ───────────────────


def test_resume_conversation_without_auth_returns_401(client):
    resp = client.post(
        "/api/conversations/1/resume", json={"approved": True}
    )
    assert resp.status_code == 401


def test_resume_conversation_with_auth_echoes_payload(client):
    resp = client.post(
        "/api/conversations/1/resume",
        json={"approved": True, "scope": ["prompt-injection"]},
        headers={"X-User-Id": "alice"},
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["ok"] is True
    assert payload["conversation_id"] == 1
    assert payload["resume_payload"]["approved"] is True
    assert payload["resume_payload"]["scope"] == ["prompt-injection"]

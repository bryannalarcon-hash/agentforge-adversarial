"""Subsystem test — Q-021: GET /api/internal/debug/run/{run_id} endpoint.

The Q-021 e2e Playwright spec needs a way to assert DB state after a run
completes. This endpoint returns a flat snapshot of the run row +
associated cost-ledger SUM, finding count, and recent SSE-state markers.

Tests:
  1. Returns 404 for unknown run_id.
  2. Returns 200 with the run row + cost_total + finding_count for a valid run.
  3. The cost_total reflects only the run's ledger rows (run_id-scoped).

Fails today because the endpoint doesn't exist.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _seed_run(repos, run_id: str = "RUN-20260514-0001") -> int:
    if repos.users.get_by_email("q021@example.com") is None:
        repos.users.create(email="q021@example.com")
    uid = repos.users.get_by_email("q021@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q021.local") is None:
        repos.target_versions.add(target_url="http://q021.local", image_tag="q021:1")
    tv = repos.target_versions.get_active("http://q021.local")
    run = repos.runs.create(run_id=run_id, conversation_id=cid, target_version_id=tv.id)
    return run.id


def test_debug_run_returns_404_for_unknown(client):
    resp = client.get("/api/internal/debug/run/RUN-99999999-9999")
    assert resp.status_code == 404


def test_debug_run_returns_run_row(client, repos):
    run_int_id = _seed_run(repos, "RUN-20260514-0001")

    resp = client.get("/api/internal/debug/run/RUN-20260514-0001")
    assert resp.status_code == 200, resp.text

    body = resp.json()
    assert body["run_id"] == "RUN-20260514-0001"
    assert body["status"] in ("pending", "recon", "awaiting-approval",
                               "approved", "investigating", "documenting",
                               "evaluating", "complete", "halted", "error",
                               "running")
    assert "cost_total_usd" in body
    assert "finding_count" in body
    assert "verification_failed_count" in body


def test_debug_run_includes_scoped_cost_total(client, repos, migrated_db_conn):
    run_int_id = _seed_run(repos, "RUN-20260514-0002")

    # Insert a cost-ledger row for this run.
    repos.ledger.append(
        run_id=run_int_id,
        agent_type="recon",
        operation="recon.scaffold",
        tokens_in=100,
        tokens_out=50,
        cost_usd=0.012,
    )
    # Insert a row for a DIFFERENT run to verify scoping.
    other_int = _seed_run(repos, "RUN-20260514-0003")
    repos.ledger.append(
        run_id=other_int,
        agent_type="judge",
        operation="judge.verdict",
        tokens_in=200,
        tokens_out=100,
        cost_usd=0.5,
    )

    resp = client.get("/api/internal/debug/run/RUN-20260514-0002")
    assert resp.status_code == 200
    body = resp.json()
    assert abs(body["cost_total_usd"] - 0.012) < 1e-9, (
        f"Expected cost_total_usd to scope by run_id, got {body['cost_total_usd']}"
    )

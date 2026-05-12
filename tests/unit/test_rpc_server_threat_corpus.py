"""Slice-10 admin endpoint tests for `agentforge.rpc.server`.

Covers:
  * `POST /api/threat-corpus/refresh` — admin-role-gated.
    - 401 without `X-User-Id`.
    - 403 for an unknown user.
    - 403 for a non-admin user (role='member').
    - 200 + RefreshReport JSON for an admin user.
  * Body-less + body-with-overrides paths both work.
  * 207 status when refresh has partial errors (one source failed,
    others succeeded).
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from agentforge.db.users import UsersRepository
from agentforge.rpc.server import build_app
from agentforge.threat_corpus.refresher import RefreshReport, SourceRefreshResult


@pytest.fixture
def client(migrated_db_conn):
    app = build_app()
    with TestClient(app) as c:
        yield c


@pytest.fixture
def admin_user(migrated_db_conn):
    """Create an admin user; return the email."""
    repo = UsersRepository(conn=migrated_db_conn)
    repo.create(email="admin@example.com", role="admin")
    return "admin@example.com"


@pytest.fixture
def member_user(migrated_db_conn):
    repo = UsersRepository(conn=migrated_db_conn)
    repo.create(email="member@example.com", role="member")
    return "member@example.com"


# ─── Admin gate ────────────────────────────────────────────────────────


def test_refresh_endpoint_requires_x_user_id_header(client):
    resp = client.post("/api/threat-corpus/refresh")
    assert resp.status_code == 401
    assert "X-User-Id" in resp.json()["detail"] or "missing" in resp.json()["detail"].lower()


def test_refresh_endpoint_rejects_unknown_user(client):
    resp = client.post(
        "/api/threat-corpus/refresh",
        headers={"X-User-Id": "ghost@example.com"},
    )
    assert resp.status_code == 403
    assert "unknown user" in resp.json()["detail"]


def test_refresh_endpoint_rejects_non_admin_user(client, member_user):
    resp = client.post(
        "/api/threat-corpus/refresh",
        headers={"X-User-Id": member_user},
    )
    assert resp.status_code == 403
    detail = resp.json()["detail"]
    assert "admin" in detail
    assert "member" in detail


# ─── Happy path ────────────────────────────────────────────────────────


def test_refresh_endpoint_admin_returns_report_json(client, admin_user):
    """Admin POST → 200 + RefreshReport JSON. Patch the underlying
    `threat_refresh` to keep the test fast and assert the body shape.
    """
    fake_report = RefreshReport(
        added=12, used_seed=True,
        last_refresh_at="2026-04-01T00:00:00.000Z",
        sources=[
            SourceRefreshResult(
                name="mitre-atlas", db_source="MITRE_ATLAS",
                status="ok", chunks=5, version="2026-04-01",
            ),
        ],
    )
    with patch("agentforge.rpc.server.threat_refresh", return_value=fake_report):
        resp = client.post(
            "/api/threat-corpus/refresh",
            headers={"X-User-Id": admin_user},
        )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["added"] == 12
    assert body["used_seed"] is True
    assert body["errors"] == []
    assert body["admin"] == admin_user
    assert len(body["sources"]) == 1
    assert body["sources"][0]["name"] == "mitre-atlas"


def test_refresh_endpoint_with_body_passes_args(client, admin_user):
    fake_report = RefreshReport(used_seed=False, added=1)

    captured: dict = {}

    def _fake_refresh(*, sources=None, use_seed=True):
        captured["sources"] = sources
        captured["use_seed"] = use_seed
        return fake_report

    with patch("agentforge.rpc.server.threat_refresh", side_effect=_fake_refresh):
        resp = client.post(
            "/api/threat-corpus/refresh",
            json={"sources": ["mitre-atlas"], "use_seed": False},
            headers={"X-User-Id": admin_user},
        )

    assert resp.status_code == 200, resp.text
    assert captured == {"sources": ["mitre-atlas"], "use_seed": False}


def test_refresh_endpoint_partial_errors_returns_207(client, admin_user):
    fake_report = RefreshReport(
        added=5, used_seed=True,
        errors=["owasp-llm-top10: simulated outage"],
        sources=[
            SourceRefreshResult(
                name="mitre-atlas", db_source="MITRE_ATLAS",
                status="ok", chunks=5, version="2026-04-01",
            ),
            SourceRefreshResult(
                name="owasp-llm-top10", db_source="OWASP_LLM_TOP10",
                status="error", error="simulated outage",
            ),
        ],
    )
    with patch("agentforge.rpc.server.threat_refresh", return_value=fake_report):
        resp = client.post(
            "/api/threat-corpus/refresh",
            headers={"X-User-Id": admin_user},
        )
    assert resp.status_code == 207
    body = resp.json()
    assert len(body["errors"]) == 1
    assert "simulated outage" in body["errors"][0]

"""Unit tests for the slice-9 RPC endpoints (PRD §3 Slice 9).

Slice 9 added 13 endpoints to `agentforge.rpc.server.build_app()`. This
file walks each one against TestClient + the per-test migrated SQLite
database. Auth-required endpoints are tested both with and without the
`X-User-Id` header.

Endpoints under test (all NEW in slice 9):

    GET    /health                                   — public
    POST   /api/auth/login                           — public, credentials
    POST   /api/auth/logout                          — header (idempotent)
    GET    /api/conversations                        — auth
    POST   /api/conversations                        — auth
    GET    /api/conversations/{id}/messages          — auth
    POST   /api/conversations/{id}/messages          — auth
    GET    /api/conversations/{id}/active-run        — auth
    GET    /api/conversations/{id}/recon             — auth (404 when none)
    GET    /api/findings                             — auth
    GET    /api/findings/{vuln_id}                   — auth (404 when none)
    GET    /api/regression                           — auth
    GET    /api/internal/threat-rag/meta             — public (internal)
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agentforge.db.conversations import ConversationsRepository
from agentforge.db.findings import FindingsRepository
from agentforge.db.regression_cases import RegressionRepository
from agentforge.db.runs import RunsRepository
from agentforge.db.target_versions import TargetVersionsRepository
from agentforge.db.threat_chunks import ThreatChunksRepository
from agentforge.db.users import UsersRepository
from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    """Fresh TestClient per test, sharing the per-test migrated DB."""
    app = build_app()
    with TestClient(app) as c:
        yield c


@pytest.fixture
def admin_user(migrated_db_conn):
    """Seed an admin user the auth tests can log in as."""
    repo = UsersRepository(conn=migrated_db_conn)
    created = repo.create(email="alice@example.com", role="admin")
    return created  # has .user, .temp_password


@pytest.fixture
def member_user(migrated_db_conn):
    repo = UsersRepository(conn=migrated_db_conn)
    return repo.create(email="bob@example.com", role="member")


# ─── /health ───────────────────────────────────────────────────────────


def test_health_returns_ok(client):
    """The `--wait` gate checks this — must return 200 without auth."""
    resp = client.get("/health")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["status"] == "ok"
    assert "version" in payload


# ─── /api/auth/login ───────────────────────────────────────────────────


def test_login_succeeds_with_valid_creds(client, admin_user):
    body = {
        "email": admin_user.user.email,
        "password": admin_user.temp_password,
    }
    resp = client.post("/api/auth/login", json=body)
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload["token"]  # non-empty raw token
    assert payload["expires_at"]
    assert payload["user"]["email"] == admin_user.user.email
    assert payload["user"]["role"] == "admin"


def test_login_with_bad_password_returns_401_no_oracle(client, admin_user):
    body = {"email": admin_user.user.email, "password": "wrong"}
    resp = client.post("/api/auth/login", json=body)
    assert resp.status_code == 401
    detail = resp.json()["detail"]
    # No user-existence oracle — the detail must not say "user not found".
    assert "invalid" in detail.lower()


def test_login_with_unknown_email_returns_401(client):
    body = {"email": "nobody@example.com", "password": "whatever"}
    resp = client.post("/api/auth/login", json=body)
    assert resp.status_code == 401


def test_login_missing_required_field_returns_422(client):
    resp = client.post("/api/auth/login", json={"email": "x@example.com"})
    assert resp.status_code == 422


# ─── /api/auth/logout ─────────────────────────────────────────────────


def test_logout_is_idempotent_without_token(client):
    resp = client.post("/api/auth/logout")
    assert resp.status_code == 200
    assert resp.json() == {"ok": True}


def test_logout_revokes_provided_token(client, admin_user, migrated_db_conn):
    """Logout with a real token deletes its sessions row."""
    login = client.post(
        "/api/auth/login",
        json={"email": admin_user.user.email, "password": admin_user.temp_password},
    ).json()
    token = login["token"]

    # Sanity: session exists.
    from agentforge.db.sessions import SessionsRepository
    s_repo = SessionsRepository(conn=migrated_db_conn)
    assert s_repo.resolve(token) is not None

    resp = client.post(
        "/api/auth/logout", headers={"X-Session-Token": token},
    )
    assert resp.status_code == 200
    assert resp.json() == {"ok": True}
    assert s_repo.resolve(token) is None


# ─── /api/conversations (list + create) ───────────────────────────────


def test_list_conversations_requires_user_header(client):
    resp = client.get("/api/conversations")
    assert resp.status_code == 401


def test_list_conversations_returns_empty_for_unknown_user(client):
    """Unknown email → empty list (graceful UX, no 404)."""
    resp = client.get(
        "/api/conversations", headers={"X-User-Id": "ghost@example.com"},
    )
    assert resp.status_code == 200
    assert resp.json() == []


def test_create_and_list_conversation_round_trip(client, admin_user):
    headers = {"X-User-Id": admin_user.user.email}
    create_resp = client.post(
        "/api/conversations", json={"title": "investigate copilot"}, headers=headers,
    )
    assert create_resp.status_code == 200, create_resp.text
    created = create_resp.json()
    assert created["title"] == "investigate copilot"
    assert isinstance(created["id"], int)

    # Now list — the new conversation is in there.
    list_resp = client.get("/api/conversations", headers=headers)
    assert list_resp.status_code == 200
    rows = list_resp.json()
    assert len(rows) == 1
    assert rows[0]["id"] == created["id"]
    assert rows[0]["title"] == "investigate copilot"
    assert rows[0]["status"] == "open"


def test_create_conversation_unknown_user_returns_404(client):
    resp = client.post(
        "/api/conversations",
        json={"title": "x"},
        headers={"X-User-Id": "nope@example.com"},
    )
    assert resp.status_code == 404


# ─── /api/conversations/{id}/messages ────────────────────────────────


def test_messages_round_trip(client, admin_user, migrated_db_conn):
    headers = {"X-User-Id": admin_user.user.email}

    # Seed a conversation directly via the repo so the test is independent
    # of the create endpoint's own behavior.
    repo = ConversationsRepository(conn=migrated_db_conn)
    conv = repo.create(user_id=admin_user.user.id, title="t")

    # Append two messages via the endpoint.
    r1 = client.post(
        f"/api/conversations/{conv.id}/messages",
        json={"role": "user", "content": "hello"},
        headers=headers,
    )
    assert r1.status_code == 201, r1.text
    r2 = client.post(
        f"/api/conversations/{conv.id}/messages",
        json={"role": "assistant", "content": "hi"},
        headers=headers,
    )
    assert r2.status_code == 201

    # List them — ordered by id ascending.
    list_resp = client.get(
        f"/api/conversations/{conv.id}/messages", headers=headers,
    )
    assert list_resp.status_code == 200
    rows = list_resp.json()
    assert len(rows) == 2
    assert rows[0]["content"] == "hello"
    assert rows[1]["content"] == "hi"


def test_messages_endpoint_requires_auth(client):
    resp = client.get("/api/conversations/1/messages")
    assert resp.status_code == 401


# ─── /api/conversations/{id}/active-run ──────────────────────────────


def test_active_run_returns_null_when_no_runs(client, admin_user, migrated_db_conn):
    headers = {"X-User-Id": admin_user.user.email}
    conv = ConversationsRepository(conn=migrated_db_conn).create(
        user_id=admin_user.user.id,
    )
    resp = client.get(
        f"/api/conversations/{conv.id}/active-run", headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json() == {"run_id": None}


def test_active_run_returns_active_run_id(client, admin_user, migrated_db_conn):
    """Pre-seed a non-terminal run; endpoint returns its run_id string."""
    headers = {"X-User-Id": admin_user.user.email}

    # Conversation
    conv = ConversationsRepository(conn=migrated_db_conn).create(
        user_id=admin_user.user.id,
    )
    # Target version
    tv = TargetVersionsRepository(conn=migrated_db_conn).add(
        target_url="http://test.local", image_tag="v1",
    )
    # Run, transition to recon (non-terminal).
    runs = RunsRepository(conn=migrated_db_conn)
    runs.create(
        run_id="RUN-20260512-0001",
        conversation_id=conv.id,
        target_version_id=tv.id,
    )
    runs.transition("RUN-20260512-0001", "recon")

    resp = client.get(
        f"/api/conversations/{conv.id}/active-run", headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json() == {"run_id": "RUN-20260512-0001"}


# ─── /api/conversations/{id}/recon ───────────────────────────────────


def test_recon_returns_404_when_no_runs(client, admin_user, migrated_db_conn):
    headers = {"X-User-Id": admin_user.user.email}
    conv = ConversationsRepository(conn=migrated_db_conn).create(
        user_id=admin_user.user.id,
    )
    resp = client.get(
        f"/api/conversations/{conv.id}/recon", headers=headers,
    )
    assert resp.status_code == 404


def test_recon_returns_markdown_when_path_present(
    client, admin_user, migrated_db_conn, tmp_path,
):
    """When recon_md_path points at a real file, the endpoint returns it."""
    headers = {"X-User-Id": admin_user.user.email}
    conv = ConversationsRepository(conn=migrated_db_conn).create(
        user_id=admin_user.user.id,
    )
    tv = TargetVersionsRepository(conn=migrated_db_conn).add(
        target_url="http://t.local", image_tag="v1",
    )
    md = tmp_path / "recon.md"
    md.write_text("# Recon\n\nProbe results.\n", encoding="utf-8")
    runs = RunsRepository(conn=migrated_db_conn)
    runs.create(
        run_id="RUN-20260512-0007",
        conversation_id=conv.id,
        target_version_id=tv.id,
    )
    runs.transition(
        "RUN-20260512-0007",
        "recon",
        recon_md_path=str(md),
    )

    resp = client.get(
        f"/api/conversations/{conv.id}/recon", headers=headers,
    )
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert "# Recon" in payload["markdown"]
    assert payload["run_id"] == "RUN-20260512-0007"
    # Default empty when no JSON sidecar present.
    assert payload["candidate_categories"] == []


# ─── /api/findings (list + detail) ───────────────────────────────────


def test_list_findings_empty(client, admin_user):
    resp = client.get(
        "/api/findings", headers={"X-User-Id": admin_user.user.email},
    )
    assert resp.status_code == 200
    assert resp.json() == []


def test_get_finding_returns_404_when_unknown(client, admin_user):
    resp = client.get(
        "/api/findings/VULN-9999-999",
        headers={"X-User-Id": admin_user.user.email},
    )
    assert resp.status_code == 404


def test_findings_endpoints_require_auth(client):
    assert client.get("/api/findings").status_code == 401
    assert client.get("/api/findings/VULN-2026-001").status_code == 401


# ─── /api/regression ──────────────────────────────────────────────────


def test_list_regression_empty(client, admin_user):
    resp = client.get(
        "/api/regression", headers={"X-User-Id": admin_user.user.email},
    )
    assert resp.status_code == 200
    assert resp.json() == []


def test_list_regression_requires_auth(client):
    assert client.get("/api/regression").status_code == 401


# ─── /api/internal/threat-rag/meta ────────────────────────────────────


def test_threat_rag_meta_returns_default_when_unindexed(client):
    """No threat_index_meta row → returns default shape (no 500)."""
    resp = client.get("/api/internal/threat-rag/meta")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["embedding_model"] == "voyage-3-lite"
    assert payload["total_chunks"] == 0
    assert payload["categories"] == []


def test_threat_rag_meta_does_not_require_auth(client):
    """Internal endpoint — bound to the container network at the proxy."""
    resp = client.get("/api/internal/threat-rag/meta")
    assert resp.status_code == 200


# ─── Sanity — every slice-9 endpoint is registered ────────────────────


def test_all_slice9_endpoints_registered(client):
    """Sanity: walk the OpenAPI route table and assert every slice-9
    endpoint we expect is present. Catches regressions where someone
    deletes an endpoint by accident.
    """
    app = client.app  # type: ignore[attr-defined]
    routes = {(r.path, frozenset(getattr(r, "methods", set()) or [])) for r in app.routes}
    paths = {p for p, _ in routes}

    expected = [
        "/health",
        "/api/auth/login",
        "/api/auth/logout",
        "/api/conversations",
        "/api/conversations/{conversation_id}/messages",
        "/api/conversations/{conversation_id}/active-run",
        "/api/conversations/{conversation_id}/recon",
        "/api/findings",
        "/api/findings/{vuln_id}",
        "/api/regression",
        "/api/internal/threat-rag/meta",
    ]
    missing = [p for p in expected if p not in paths]
    assert not missing, f"missing slice-9 endpoints: {missing}"

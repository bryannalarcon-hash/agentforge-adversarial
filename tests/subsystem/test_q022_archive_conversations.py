"""Subsystem test — Q-022: DELETE conversation soft-archive.

After the fix:
  1. Migration 005 adds archived_at column to conversations.
  2. ConversationsRepository.archive() stamps the timestamp.
  3. list_for_user() defaults to archived_at IS NULL.
  4. DELETE /api/conversations/{id} returns 204 and archives the row.
  5. Audit-trail rows (runs, findings, ledger) survive archival.

Fails today because the column, method, and endpoint don't exist.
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


def _seed_user_conv(repos, email: str = "q022@example.com"):
    if repos.users.get_by_email(email) is None:
        repos.users.create(email=email)
    uid = repos.users.get_by_email(email).id
    conv = repos.conversations.create(user_id=uid)
    return uid, conv.id


def test_migration_005_adds_archived_at_column(migrated_db_conn):
    cols = [
        r["name"]
        for r in migrated_db_conn.execute("PRAGMA table_info(conversations)").fetchall()
    ]
    assert "archived_at" in cols, (
        f"conversations missing archived_at; Q-022 migration not applied. Got: {cols}"
    )


def test_archive_method_stamps_timestamp(repos, migrated_db_conn):
    uid, conv_id = _seed_user_conv(repos)
    repos.conversations.archive(conv_id)
    row = migrated_db_conn.execute(
        "SELECT archived_at FROM conversations WHERE id = ?", (conv_id,)
    ).fetchone()
    assert row["archived_at"] is not None
    assert row["archived_at"].startswith("20")  # ISO timestamp


def test_list_for_user_excludes_archived_by_default(repos):
    uid, conv_id = _seed_user_conv(repos)
    # Add a second conversation, archive the first.
    second = repos.conversations.create(user_id=uid)
    repos.conversations.archive(conv_id)
    listed = repos.conversations.list_for_user(uid)
    listed_ids = [c.id for c in listed]
    assert conv_id not in listed_ids, "Archived conversation must not appear by default"
    assert second.id in listed_ids


def test_list_for_user_includes_archived_when_requested(repos):
    uid, conv_id = _seed_user_conv(repos)
    repos.conversations.archive(conv_id)
    listed = repos.conversations.list_for_user(uid, include_archived=True)
    listed_ids = [c.id for c in listed]
    assert conv_id in listed_ids


def test_delete_endpoint_archives_and_returns_204(client, repos, migrated_db_conn):
    uid, conv_id = _seed_user_conv(repos)
    resp = client.delete(
        f"/api/conversations/{conv_id}",
        headers={"X-User-Id": "q022@example.com"},
    )
    assert resp.status_code == 204, f"Expected 204, got {resp.status_code}: {resp.text}"

    # GET /api/conversations no longer lists it.
    list_resp = client.get(
        "/api/conversations",
        headers={"X-User-Id": "q022@example.com"},
    )
    assert list_resp.status_code == 200
    listed = list_resp.json()
    listed_ids = [c["id"] for c in listed]
    assert conv_id not in listed_ids


def test_delete_unknown_returns_404(client, repos):
    _seed_user_conv(repos)  # ensure user exists
    resp = client.delete(
        "/api/conversations/9999999",
        headers={"X-User-Id": "q022@example.com"},
    )
    assert resp.status_code == 404


def test_archived_conversation_preserves_runs(repos, migrated_db_conn):
    """When a conversation is archived, its runs (if any) survive."""
    uid, conv_id = _seed_user_conv(repos)
    if repos.target_versions.get_active("http://q022.local") is None:
        repos.target_versions.add(target_url="http://q022.local", image_tag="q022:1")
    tv = repos.target_versions.get_active("http://q022.local")
    repos.runs.create(
        run_id="RUN-20260101-9999", conversation_id=conv_id, target_version_id=tv.id,
    )

    repos.conversations.archive(conv_id)

    # Run row still exists.
    row = migrated_db_conn.execute(
        "SELECT run_id FROM runs WHERE conversation_id = ?", (conv_id,)
    ).fetchone()
    assert row is not None and row["run_id"] == "RUN-20260101-9999"

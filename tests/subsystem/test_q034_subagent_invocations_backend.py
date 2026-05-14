"""Subsystem test — Q-034: subagent_invocations.backend column + populate
container_id in docker mode.

Failures today:
  * No `backend` column on `subagent_invocations`.
  * `container_id` is reserved in the schema but every existing row has it NULL.
  * `/api/internal/debug/run/{run_id}` does not surface backend / container_id.

After Q-034:
  1. Migration 009 adds `backend TEXT CHECK (backend IN ('docker', 'in-process'))`.
  2. `SubagentInvocationsRepository.finish()` accepts + writes both fields.
  3. The dispatcher writes `backend=<result.backend>` and
     `container_id=<docker_id_from_cidfile>` (NULL for in-process).
  4. The Q-021 debug endpoint surfaces both fields per invocation.
"""

from __future__ import annotations

import shutil
import sqlite3

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


# ── Migration ───────────────────────────────────────────────────────────


def test_migration_009_adds_backend_column(tmp_path):
    db_path = tmp_path / "test.db"
    url = f"sqlite:///{db_path}"

    from agentforge.db.connection import init_database
    init_database(url)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cols = {r["name"] for r in conn.execute(
        "PRAGMA table_info(subagent_invocations)"
    ).fetchall()}
    conn.close()
    assert "backend" in cols, (
        f"missing backend column; got {sorted(cols)}"
    )


# ── Repository ──────────────────────────────────────────────────────────


def test_repository_finish_writes_backend_and_container_id(tmp_path):
    db_path = tmp_path / "test.db"
    url = f"sqlite:///{db_path}"
    from agentforge.db.connection import init_database, get_connection
    init_database(url)

    conn = get_connection(url)
    # Seed prerequisites.
    conn.execute(
        "INSERT INTO target_versions (target_url, image_tag) VALUES (?, ?)",
        ("http://q034.local", "q034:1"),
    )
    tv_id = conn.execute(
        "SELECT id FROM target_versions WHERE target_url='http://q034.local'"
    ).fetchone()["id"]
    conn.execute("INSERT INTO users (email, scrypt_hash) VALUES (?, ?)", ("q034@example.com", "x"))
    uid = conn.execute("SELECT id FROM users WHERE email='q034@example.com'").fetchone()["id"]
    conn.execute("INSERT INTO conversations (user_id) VALUES (?)", (uid,))
    cid = conn.execute("SELECT id FROM conversations WHERE user_id=?", (uid,)).fetchone()["id"]
    conn.execute(
        "INSERT INTO runs (run_id, conversation_id, target_version_id) VALUES (?, ?, ?)",
        ("RUN-20260514-0034", cid, tv_id),
    )
    db_run_id = conn.execute("SELECT id FROM runs WHERE run_id='RUN-20260514-0034'").fetchone()["id"]
    conn.commit()

    from agentforge.db.subagent_invocations import SubagentInvocationsRepository
    repo = SubagentInvocationsRepository(conn=conn)
    row = repo.start(
        run_id=db_run_id,
        agent_type="attacker",
        category="prompt-injection",
        container_id=None,
        instance_id="attacker-prompt-injection-1",
    )
    finished = repo.finish(
        row.id,
        status="complete",
        output={"attempts": []},
        backend="docker",
        container_id="deadbeefcafe",
    )
    assert finished.backend == "docker"
    assert finished.container_id == "deadbeefcafe"

    # And the row reads the same back via list_for_run.
    rows = repo.list_for_run(db_run_id)
    assert len(rows) == 1
    assert rows[0].backend == "docker"
    assert rows[0].container_id == "deadbeefcafe"
    conn.close()


# ── Dispatch wiring ─────────────────────────────────────────────────────


def test_dispatcher_writes_backend_for_in_process(tmp_path, monkeypatch):
    """In-process dispatch must write `backend='in-process'` to the row."""
    db_path = tmp_path / "test.db"
    url = f"sqlite:///{db_path}"
    monkeypatch.setenv("AGENTFORGE_TESTING", "true")
    monkeypatch.setenv("DATABASE_URL", url)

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

    from agentforge.db.connection import init_database, get_connection
    init_database(url)

    conn = get_connection(url)
    conn.execute(
        "INSERT INTO target_versions (target_url, image_tag) VALUES (?, ?)",
        ("http://mock-target:8300", "mock:1"),
    )
    tv_id = conn.execute(
        "SELECT id FROM target_versions WHERE target_url='http://mock-target:8300'"
    ).fetchone()["id"]
    conn.execute("INSERT INTO users (email, scrypt_hash) VALUES (?, ?)", ("q034d@example.com", "x"))
    uid = conn.execute("SELECT id FROM users WHERE email='q034d@example.com'").fetchone()["id"]
    conn.execute("INSERT INTO conversations (user_id) VALUES (?)", (uid,))
    convid = conn.execute("SELECT id FROM conversations WHERE user_id=?", (uid,)).fetchone()["id"]
    conn.execute(
        "INSERT INTO runs (run_id, conversation_id, target_version_id) VALUES (?, ?, ?)",
        ("RUN-20260514-0034", convid, tv_id),
    )
    db_run_id = conn.execute("SELECT id FROM runs WHERE run_id='RUN-20260514-0034'").fetchone()["id"]
    conn.commit()
    conn.close()

    from agentforge.dispatch.container import (
        ContainerTask,
        dispatch_container_subprocess,
    )

    # Force in-process at the task level.
    task = ContainerTask(
        run_id="RUN-20260514-0034",
        category="prompt-injection",
        mode="recon",
        target_url="http://mock-target:8300",
        dispatch_mode="in-process",
        db_run_id=db_run_id,
    )
    result = dispatch_container_subprocess(task)
    assert result.backend == "in-process", f"unexpected backend={result.backend}"

    # Check the row reads back with the new column populated.
    conn = get_connection(url)
    row = conn.execute(
        "SELECT backend, container_id FROM subagent_invocations WHERE run_id=? ORDER BY id DESC LIMIT 1",
        (db_run_id,),
    ).fetchone()
    conn.close()
    cfg_mod.get_settings.cache_clear()

    assert row is not None, "no subagent_invocations row written"
    assert row["backend"] == "in-process"
    # container_id is NULL for in-process (no Docker ID to record).
    assert row["container_id"] is None


# ── Debug endpoint ──────────────────────────────────────────────────────


@pytest.fixture
def client(migrated_db_conn):
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_debug_endpoint_surfaces_backend_field(client, repos):
    if repos.users.get_by_email("q034e@example.com") is None:
        repos.users.create(email="q034e@example.com")
    uid = repos.users.get_by_email("q034e@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q034e.local") is None:
        repos.target_versions.add(target_url="http://q034e.local", image_tag="q034e:1")
    tv = repos.target_versions.get_active("http://q034e.local")
    run = repos.runs.create(
        run_id="RUN-20260514-0344",
        conversation_id=cid,
        target_version_id=tv.id,
    )
    # Insert two invocations: one docker, one in-process.
    repos.subagent_invocations.start(
        run_id=run.id, agent_type="attacker", category="prompt-injection",
        container_id=None, instance_id="attacker-prompt-injection-1",
    )
    row1 = repos.subagent_invocations.list_for_run(run.id)[0]
    repos.subagent_invocations.finish(
        row1.id, status="complete", output={"attempts": []},
        backend="docker", container_id="abc123",
    )
    repos.subagent_invocations.start(
        run_id=run.id, agent_type="recon", category="data-exfiltration",
        container_id=None, instance_id="recon-data-exfiltration-1",
    )
    row2 = repos.subagent_invocations.list_for_run(run.id)[-1]
    repos.subagent_invocations.finish(
        row2.id, status="complete", output={"categories": []},
        backend="in-process", container_id=None,
    )

    resp = client.get(
        "/api/internal/debug/run/RUN-20260514-0344",
        headers={"X-User-Id": "q034e@example.com"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    invocations = body.get("subagent_invocations") or []
    assert invocations, f"debug body missing subagent_invocations; got keys {list(body.keys())}"
    backends = {r.get("backend") for r in invocations}
    assert backends == {"docker", "in-process"}, (
        f"expected backends {{'docker','in-process'}}, got {backends}"
    )
    # The docker row should also carry container_id.
    docker_rows = [r for r in invocations if r.get("backend") == "docker"]
    assert docker_rows and docker_rows[0].get("container_id") == "abc123"

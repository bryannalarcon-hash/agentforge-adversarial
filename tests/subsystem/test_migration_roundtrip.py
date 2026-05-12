"""Subsystem test: migration roundtrip.

Per PRD §3 Slice 1 acceptance:
- Apply migrations to fresh DB.
- Dump schema.
- Drop all.
- Reapply.
- Dump again.
- Assert identical.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from agentforge.db.connection import get_connection, init_database


def _dump_schema(conn: sqlite3.Connection) -> list[tuple[str, str, str]]:
    """Return a normalized [(type, name, sql)] dump of user objects.

    Excludes sqlite_*, the migrations bookkeeping table, and any synthetic
    indexes sqlite creates for AUTOINCREMENT (sqlite_autoindex_*).
    """
    rows = conn.execute(
        "SELECT type, name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' "
        "  AND name NOT LIKE '_schema_%' "
        "ORDER BY type, name"
    ).fetchall()
    out: list[tuple[str, str, str]] = []
    for r in rows:
        sql = (r["sql"] or "").strip()
        # Normalize whitespace so reformatting doesn't cause false diffs.
        sql_norm = " ".join(sql.split())
        out.append((r["type"], r["name"], sql_norm))
    return out


def _drop_everything(conn: sqlite3.Connection) -> None:
    """Tear down user objects so we can re-apply migrations cleanly."""
    # Triggers must drop before tables they target (ON DELETE etc).
    rows = conn.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE type IN ('trigger', 'index', 'view', 'table') "
        "  AND name NOT LIKE 'sqlite_%' "
    ).fetchall()
    # Drop in dependency order: triggers, indexes, views, tables.
    order = {"trigger": 0, "index": 1, "view": 2, "table": 3}
    for r in sorted(rows, key=lambda r: order.get(r["type"], 9)):
        kind = r["type"].upper()
        # Skip sqlite_ system objects defensively.
        if r["name"].startswith("sqlite_"):
            continue
        # Skip auto-created indexes — they get dropped with their tables.
        if r["type"] == "index" and r["name"].startswith("sqlite_autoindex"):
            continue
        conn.execute(f"DROP {kind} IF EXISTS {r['name']}")


def test_migration_roundtrip_produces_identical_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    db_path = tmp_path / "roundtrip.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:////{str(db_path).lstrip('/')}")
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", "/nonexistent/agentforge.yaml")

    import importlib
    import sys
    import agentforge.config as cfg_mod
    importlib.reload(cfg_mod)
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass

    # Apply migrations once.
    init_database()
    conn = get_connection()
    first_dump = _dump_schema(conn)
    assert first_dump, "first migration produced no schema objects"

    # Drop everything (incl. _schema_migrations) and re-apply.
    _drop_everything(conn)
    conn.execute("DROP TABLE IF EXISTS _schema_migrations")
    conn.commit()

    # Verify nothing user-defined remains.
    remaining = conn.execute(
        "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
    ).fetchall()
    # sqlite-vec virtual tables can leave shadow tables that aren't
    # easily droppable from outside the extension; the roundtrip is
    # about user-authored migration content.
    user_remaining = [
        r["name"] for r in remaining
        if not r["name"].startswith("sqlite_")
        and not r["name"].startswith("threat_chunks_vec_")
        and r["name"] != "threat_chunks_vec"
    ]
    assert not user_remaining, f"residue after drop: {user_remaining}"

    # Close + reopen so the migration runner uses a fresh connection that
    # picks up the bare-bones DB.
    conn.close()
    init_database()
    conn = get_connection()
    second_dump = _dump_schema(conn)
    conn.close()

    assert first_dump == second_dump, (
        "schema dumps differ between first and second migration runs"
    )


def test_migrations_are_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "idem.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:////{str(db_path).lstrip('/')}")
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", "/nonexistent/agentforge.yaml")

    import importlib
    import sys
    import agentforge.config as cfg_mod
    importlib.reload(cfg_mod)
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass

    first = init_database()
    second = init_database()
    third = init_database()
    assert first["applied"] >= 1
    assert second["applied"] == 0
    assert third["applied"] == 0
    assert first["total_tables"] == second["total_tables"] == third["total_tables"]

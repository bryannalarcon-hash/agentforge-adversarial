"""V11 — cost_ledger_append_only. BEFORE UPDATE/DELETE triggers must exist + fire."""

from __future__ import annotations

import sqlite3

import pytest

from agentforge.db.cost_ledger import LedgerRepository
from agentforge.verifier.checks import check_cost_ledger_append_only

from ._helpers import build_ctx


def test_v11_passes_when_triggers_present(migrated_db_conn, runtime_dir):
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_cost_ledger_append_only({}, ctx)
    assert res.passed, res.detail
    assert "cost_ledger_no_update" in res.detail["triggers_present"]
    assert "cost_ledger_no_delete" in res.detail["triggers_present"]


def test_v11_triggers_actually_block_mutations(migrated_db_conn):
    """Smoke: prove the trigger fires on UPDATE / DELETE."""
    LedgerRepository(conn=migrated_db_conn).append(
        agent_type="attacker", operation="messages.create", cost_usd=0.01,
    )
    with pytest.raises(sqlite3.IntegrityError):
        migrated_db_conn.execute("UPDATE cost_ledger SET cost_usd = 99 WHERE id = 1")
    with pytest.raises(sqlite3.IntegrityError):
        migrated_db_conn.execute("DELETE FROM cost_ledger WHERE id = 1")


def test_v11_fails_when_triggers_missing(migrated_db_conn, runtime_dir):
    migrated_db_conn.execute("DROP TRIGGER IF EXISTS cost_ledger_no_update")
    migrated_db_conn.execute("DROP TRIGGER IF EXISTS cost_ledger_no_delete")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_cost_ledger_append_only({}, ctx)
    assert not res.passed
    assert set(res.detail["missing_triggers"]) == {
        "cost_ledger_no_update", "cost_ledger_no_delete",
    }

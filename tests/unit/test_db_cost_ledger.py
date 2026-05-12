"""Unit tests for LedgerRepository (V11 — APPEND-ONLY)."""

from __future__ import annotations

import sqlite3

import pytest


def test_append_inserts_row(repos):
    row = repos.ledger.append(
        agent_type="judge", operation="llm.completion",
        cost_usd=0.012, tokens_in=100, tokens_out=50,
    )
    assert row.agent_type == "judge"
    assert row.operation == "llm.completion"
    assert row.cost_usd == pytest.approx(0.012)
    assert row.tokens_in == 100
    assert row.tokens_out == 50
    assert row.run_id is None  # nullable


def test_append_with_run_fk(repos):
    uid = repos.users.create(email="led@example.com").user.id
    cid = repos.conversations.create(user_id=uid).id
    tv = repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    rid = repos.runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id
    row = repos.ledger.append(
        agent_type="recon", operation="rag.embed", cost_usd=0.001, run_id=rid,
    )
    assert row.run_id == rid


def test_append_negative_cost_raises_value_error(repos):
    with pytest.raises(ValueError):
        repos.ledger.append(
            agent_type="judge", operation="llm.completion", cost_usd=-0.01,
        )


def test_append_zero_cost_is_allowed(repos):
    row = repos.ledger.append(
        agent_type="judge", operation="llm.completion", cost_usd=0.0,
    )
    assert row.cost_usd == 0.0


def test_repo_exposes_no_update_or_delete():
    """V11 / ARCHITECTURE.md §2.6 — only `.append()` is allowed on the surface."""
    from agentforge.db.cost_ledger import LedgerRepository
    public = [
        name for name in vars(LedgerRepository) if not name.startswith("_")
    ]
    # Aggregations are reads, not mutators — but mutators must be limited.
    assert "update" not in public
    assert "delete" not in public
    assert "remove" not in public
    assert "append" in public


def test_db_trigger_blocks_update(repos):
    repos.ledger.append(
        agent_type="judge", operation="llm.completion", cost_usd=0.01,
    )
    with pytest.raises(sqlite3.IntegrityError):
        repos.conn.execute("UPDATE cost_ledger SET cost_usd = 0.99 WHERE id = 1")


def test_db_trigger_blocks_delete(repos):
    repos.ledger.append(
        agent_type="judge", operation="llm.completion", cost_usd=0.01,
    )
    with pytest.raises(sqlite3.IntegrityError):
        repos.conn.execute("DELETE FROM cost_ledger WHERE id = 1")


def test_sum_for_run(repos):
    uid = repos.users.create(email="sum@example.com").user.id
    cid = repos.conversations.create(user_id=uid).id
    tv = repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    rid = repos.runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id
    repos.ledger.append(
        agent_type="recon", operation="x", cost_usd=0.10, run_id=rid,
    )
    repos.ledger.append(
        agent_type="recon", operation="x", cost_usd=0.05, run_id=rid,
    )
    repos.ledger.append(
        agent_type="recon", operation="x", cost_usd=0.99, run_id=None,
    )
    assert repos.ledger.sum_for_run(rid) == pytest.approx(0.15)


def test_sum_for_run_zero_when_empty(repos):
    assert repos.ledger.sum_for_run(99999) == 0.0


def test_sum_for_period(repos):
    repos.ledger.append(agent_type="judge", operation="x", cost_usd=0.5)
    # Wide window — sum >= 0.5
    out = repos.ledger.sum_for_period(
        "1970-01-01T00:00:00.000Z", "2999-12-31T00:00:00.000Z"
    )
    assert out >= 0.5


def test_sum_for_period_excludes_outside_window(repos):
    repos.ledger.append(agent_type="judge", operation="x", cost_usd=0.5)
    # Far-past window — should be empty
    out = repos.ledger.sum_for_period(
        "1900-01-01T00:00:00.000Z", "1900-12-31T00:00:00.000Z"
    )
    assert out == 0.0

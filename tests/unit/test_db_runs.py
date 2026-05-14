"""Unit tests for RunsRepository — including the state-machine."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agentforge.db.runs import InvalidTransition, generate_run_id


def _setup_run(repos, run_id: str = "RUN-20260101-0001"):
    """Idempotent: re-uses user / conversation / target if they already exist."""
    if repos.users.get_by_email("r@example.com") is None:
        repos.users.create(email="r@example.com")
    uid = repos.users.get_by_email("r@example.com").id

    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id

    if repos.target_versions.get_active("http://t.local") is None:
        repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    tv = repos.target_versions.get_active("http://t.local")

    return repos.runs.create(
        run_id=run_id, conversation_id=cid, target_version_id=tv.id,
    )


def test_generate_run_id_format():
    rid = generate_run_id(now=datetime(2026, 5, 12, tzinfo=timezone.utc), sequence=7)
    assert rid == "RUN-20260512-0007"


def test_generate_run_id_uses_now_by_default():
    rid = generate_run_id(sequence=1)
    assert rid.startswith("RUN-")
    assert rid.endswith("-0001")
    assert len(rid) == len("RUN-YYYYMMDD-NNNN")


def test_create_returns_pending_run(repos):
    row = _setup_run(repos)
    assert row.status == "pending"
    assert row.run_id == "RUN-20260101-0001"


def test_create_duplicate_run_id_raises(repos):
    _setup_run(repos)
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        _setup_run(repos)  # same run_id


def test_get_returns_row(repos):
    _setup_run(repos)
    row = repos.runs.get("RUN-20260101-0001")
    assert row is not None
    assert row.run_id == "RUN-20260101-0001"


def test_get_unknown_returns_none(repos):
    assert repos.runs.get("RUN-99999999-0001") is None


def test_legal_transition_pending_to_recon(repos):
    _setup_run(repos)
    out = repos.runs.transition("RUN-20260101-0001", "recon")
    assert out.status == "recon"


def test_full_happy_path_transitions(repos):
    """Full new state machine: pending→recon→awaiting-approval→approved
    →investigating→documenting→evaluating→complete."""
    _setup_run(repos)
    repos.runs.transition("RUN-20260101-0001", "recon")
    repos.runs.transition(
        "RUN-20260101-0001", "awaiting-approval",
        recon_md_path="data/reports/recon.md",
        recon_json_path="data/reports/recon.json",
    )
    repos.runs.transition("RUN-20260101-0001", "approved")
    repos.runs.transition("RUN-20260101-0001", "investigating")
    repos.runs.transition("RUN-20260101-0001", "documenting")
    repos.runs.transition("RUN-20260101-0001", "evaluating")
    out = repos.runs.transition("RUN-20260101-0001", "complete")
    assert out.status == "complete"
    assert out.recon_md_path == "data/reports/recon.md"
    assert out.recon_json_path == "data/reports/recon.json"


def test_illegal_transition_raises(repos):
    _setup_run(repos)
    with pytest.raises(InvalidTransition):
        repos.runs.transition("RUN-20260101-0001", "complete")  # pending → complete


def test_terminal_state_blocks_further_transitions(repos):
    _setup_run(repos)
    repos.runs.transition("RUN-20260101-0001", "recon")
    repos.runs.transition("RUN-20260101-0001", "halted", halt_reason="user-stop")
    with pytest.raises(InvalidTransition):
        repos.runs.transition("RUN-20260101-0001", "running")


def test_halted_records_halt_reason_and_halted_at(repos):
    _setup_run(repos)
    repos.runs.transition("RUN-20260101-0001", "recon")
    out = repos.runs.transition(
        "RUN-20260101-0001", "halted", halt_reason="budget exceeded"
    )
    assert out.halt_reason == "budget exceeded"
    assert out.halted_at is not None


def test_error_records_halted_at(repos):
    _setup_run(repos)
    out = repos.runs.transition("RUN-20260101-0001", "error", halt_reason="boom")
    assert out.halted_at is not None
    assert out.halt_reason == "boom"


def test_transition_unknown_run_raises(repos):
    with pytest.raises(LookupError):
        repos.runs.transition("RUN-99999999-9999", "recon")


def test_count_for_date_counts_matching_runs(repos):
    _setup_run(repos, run_id="RUN-20260101-0001")
    _setup_run(repos, run_id="RUN-20260101-0002")
    assert repos.runs.count_for_date("20260101") == 2
    assert repos.runs.count_for_date("20260102") == 0


def test_list_for_conversation(repos):
    _setup_run(repos, run_id="RUN-20260101-0001")
    # second run sharing same conversation
    cid = repos.runs.get("RUN-20260101-0001").conversation_id
    tv_id = repos.runs.get("RUN-20260101-0001").target_version_id
    repos.runs.create(
        run_id="RUN-20260101-0002", conversation_id=cid, target_version_id=tv_id,
    )
    rows = repos.runs.list_for_conversation(cid)
    # ordered by id DESC
    assert [r.run_id for r in rows] == ["RUN-20260101-0002", "RUN-20260101-0001"]

"""Subsystem test — Q-002: DB status enum doesn't match the in-graph status enum.

Verifies that the expanded status values (approved, investigating, documenting,
evaluating) are accepted by both the Python _ALLOWED map and the SQL CHECK
constraint. Fails today because these statuses are not in the current enum.
"""

from __future__ import annotations

import sqlite3

import pytest

from agentforge.db.runs import InvalidTransition


def _setup_run(repos, run_id: str = "RUN-20260101-0001"):
    if repos.users.get_by_email("q002@example.com") is None:
        repos.users.create(email="q002@example.com")
    uid = repos.users.get_by_email("q002@example.com").id

    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id

    if repos.target_versions.get_active("http://q002.local") is None:
        repos.target_versions.add(target_url="http://q002.local", image_tag="q002:1")
    tv = repos.target_versions.get_active("http://q002.local")

    return repos.runs.create(run_id=run_id, conversation_id=cid, target_version_id=tv.id)


def test_approved_status_allowed_by_python_enum(repos):
    """awaiting-approval → approved must not raise InvalidTransition."""
    _setup_run(repos)
    repos.runs.transition("RUN-20260101-0001", "recon")
    repos.runs.transition("RUN-20260101-0001", "awaiting-approval")
    # Fails today: "approved" not in _ALLOWED["awaiting-approval"]
    out = repos.runs.transition("RUN-20260101-0001", "approved")
    assert out.status == "approved"


def test_investigating_status_allowed(repos):
    """approved → investigating must be a valid transition."""
    _setup_run(repos, run_id="RUN-20260101-0002")
    repos.runs.transition("RUN-20260101-0002", "recon")
    repos.runs.transition("RUN-20260101-0002", "awaiting-approval")
    repos.runs.transition("RUN-20260101-0002", "approved")
    out = repos.runs.transition("RUN-20260101-0002", "investigating")
    assert out.status == "investigating"


def test_investigating_self_loop_allowed(repos):
    """investigating → investigating (orchestrator cycle across categories) must be valid."""
    _setup_run(repos, run_id="RUN-20260101-0003")
    repos.runs.transition("RUN-20260101-0003", "recon")
    repos.runs.transition("RUN-20260101-0003", "awaiting-approval")
    repos.runs.transition("RUN-20260101-0003", "approved")
    repos.runs.transition("RUN-20260101-0003", "investigating")
    out = repos.runs.transition("RUN-20260101-0003", "investigating")
    assert out.status == "investigating"


def test_documenting_status_allowed(repos):
    """investigating → documenting must be a valid transition."""
    _setup_run(repos, run_id="RUN-20260101-0004")
    repos.runs.transition("RUN-20260101-0004", "recon")
    repos.runs.transition("RUN-20260101-0004", "awaiting-approval")
    repos.runs.transition("RUN-20260101-0004", "approved")
    repos.runs.transition("RUN-20260101-0004", "investigating")
    out = repos.runs.transition("RUN-20260101-0004", "documenting")
    assert out.status == "documenting"


def test_evaluating_status_allowed(repos):
    """documenting → evaluating must be a valid transition."""
    _setup_run(repos, run_id="RUN-20260101-0005")
    repos.runs.transition("RUN-20260101-0005", "recon")
    repos.runs.transition("RUN-20260101-0005", "awaiting-approval")
    repos.runs.transition("RUN-20260101-0005", "approved")
    repos.runs.transition("RUN-20260101-0005", "investigating")
    repos.runs.transition("RUN-20260101-0005", "documenting")
    out = repos.runs.transition("RUN-20260101-0005", "evaluating")
    assert out.status == "evaluating"


def test_full_expanded_happy_path(repos):
    """Full new state machine: pending → recon → awaiting-approval → approved
    → investigating (×2) → documenting → evaluating → complete."""
    _setup_run(repos, run_id="RUN-20260101-0006")
    repos.runs.transition("RUN-20260101-0006", "recon")
    repos.runs.transition("RUN-20260101-0006", "awaiting-approval")
    repos.runs.transition("RUN-20260101-0006", "approved")
    repos.runs.transition("RUN-20260101-0006", "investigating")
    repos.runs.transition("RUN-20260101-0006", "investigating")  # self-loop
    repos.runs.transition("RUN-20260101-0006", "documenting")
    repos.runs.transition("RUN-20260101-0006", "evaluating")
    out = repos.runs.transition("RUN-20260101-0006", "complete")
    assert out.status == "complete"


def test_sql_check_constraint_accepts_approved(repos):
    """Direct SQL INSERT with status='approved' must not fail the CHECK constraint."""
    _setup_run(repos, run_id="RUN-20260101-0007")
    # Force-update via raw SQL to test the CHECK constraint (bypass the Python state machine).
    # Fails today: CHECK constraint only allows the old set.
    repos.conn.execute(
        "UPDATE runs SET status='approved' WHERE run_id='RUN-20260101-0007'"
    )
    row = repos.conn.execute(
        "SELECT status FROM runs WHERE run_id='RUN-20260101-0007'"
    ).fetchone()
    assert row["status"] == "approved"


def test_sql_check_constraint_accepts_all_new_statuses(repos):
    """All four new statuses must be accepted by the SQL CHECK constraint."""
    new_statuses = ["approved", "investigating", "documenting", "evaluating"]
    _setup_run(repos, run_id="RUN-20260101-0008")
    for status in new_statuses:
        repos.conn.execute(
            "UPDATE runs SET status=? WHERE run_id='RUN-20260101-0008'", (status,)
        )
        row = repos.conn.execute(
            "SELECT status FROM runs WHERE run_id='RUN-20260101-0008'"
        ).fetchone()
        assert row["status"] == status, f"SQL CHECK rejected status={status!r}"


def test_old_illegal_transitions_still_blocked(repos):
    """The expanded _ALLOWED must not accidentally open illegal transitions."""
    _setup_run(repos, run_id="RUN-20260101-0009")
    # pending → complete (always illegal)
    with pytest.raises(InvalidTransition):
        repos.runs.transition("RUN-20260101-0009", "complete")

    # evaluating → recon (going backwards is illegal)
    repos.runs.transition("RUN-20260101-0009", "recon")
    repos.runs.transition("RUN-20260101-0009", "awaiting-approval")
    repos.runs.transition("RUN-20260101-0009", "approved")
    repos.runs.transition("RUN-20260101-0009", "investigating")
    repos.runs.transition("RUN-20260101-0009", "documenting")
    repos.runs.transition("RUN-20260101-0009", "evaluating")
    with pytest.raises(InvalidTransition):
        repos.runs.transition("RUN-20260101-0009", "recon")

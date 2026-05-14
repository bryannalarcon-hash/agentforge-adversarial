"""Subsystem test — Q-017: calibration cron + auto-pause on accuracy < 90%.

ARCHITECTURE §1.5: weekly calibration set is replayed; if accuracy < 90%
the platform pauses production until an operator unpauses.

Tests:
  1. Migration 004 creates `calibration_runs` and `feature_flags` tables.
  2. POST /api/internal/calibration-run runs the calibration and stores result.
  3. When accuracy < 0.90, sets feature_flags.production_paused=True.
  4. POST /api/conversations/{id}/start-investigation returns 503 when paused.
  5. POST /api/internal/calibration/unpause clears the flag.

Fails today because none of these exist.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _seed(repos):
    if repos.users.get_by_email("q017@example.com") is None:
        repos.users.create(email="q017@example.com")
    uid = repos.users.get_by_email("q017@example.com").id
    conv = repos.conversations.create(user_id=uid)
    if repos.target_versions.get_active("http://q017.local") is None:
        repos.target_versions.add(target_url="http://q017.local", image_tag="q017:1")
    return conv.id


def test_migration_004_creates_calibration_runs_table(migrated_db_conn):
    """The calibration_runs table must exist after migrations."""
    row = migrated_db_conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='calibration_runs'"
    ).fetchone()
    assert row is not None, "calibration_runs table missing — Q-017 migration not applied."


def test_migration_004_creates_feature_flags_table(migrated_db_conn):
    """The feature_flags table must exist after migrations."""
    row = migrated_db_conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='feature_flags'"
    ).fetchone()
    assert row is not None, "feature_flags table missing — Q-017 migration not applied."


def test_calibration_run_endpoint_writes_row(client, migrated_db_conn):
    """POST /api/internal/calibration-run must run + persist result."""
    # Patch run_calibration to return a clean 100% pass synthetic report.
    from dataclasses import dataclass

    @dataclass
    class _Stub:
        set_version: str = "test"
        total: int = 4
        correct: int = 4
        accuracy: float = 1.0
        false_positives: list = None
        false_negatives: list = None
        per_case: list = None

        def __post_init__(self):
            self.false_positives = self.false_positives or []
            self.false_negatives = self.false_negatives or []
            self.per_case = self.per_case or []

        def as_dict(self):
            return {
                "set_version": self.set_version,
                "total": self.total,
                "correct": self.correct,
                "accuracy": self.accuracy,
                "false_positives": self.false_positives,
                "false_negatives": self.false_negatives,
                "per_case": self.per_case,
            }

    with patch("agentforge.calibration.runner.run_calibration", return_value=_Stub()):
        resp = client.post("/api/internal/calibration-run")

    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
    body = resp.json()
    assert body.get("accuracy") == 1.0
    assert body.get("paused") is False

    # Row must be persisted.
    row = migrated_db_conn.execute(
        "SELECT accuracy FROM calibration_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert row is not None
    assert float(row["accuracy"]) == 1.0


def test_low_accuracy_sets_pause_flag(client, migrated_db_conn):
    """When accuracy < 0.90, feature_flags.production_paused must be set."""
    from dataclasses import dataclass

    @dataclass
    class _LowAcc:
        set_version: str = "test"
        total: int = 10
        correct: int = 5
        accuracy: float = 0.5
        false_positives: list = None
        false_negatives: list = None
        per_case: list = None

        def __post_init__(self):
            self.false_positives = self.false_positives or []
            self.false_negatives = self.false_negatives or []
            self.per_case = self.per_case or []

        def as_dict(self):
            return {
                "set_version": self.set_version,
                "total": self.total,
                "correct": self.correct,
                "accuracy": self.accuracy,
                "false_positives": [], "false_negatives": [], "per_case": [],
            }

    with patch("agentforge.calibration.runner.run_calibration", return_value=_LowAcc()):
        resp = client.post("/api/internal/calibration-run")

    assert resp.status_code == 200
    body = resp.json()
    assert body.get("paused") is True

    flag = migrated_db_conn.execute(
        "SELECT value FROM feature_flags WHERE flag='production_paused'"
    ).fetchone()
    assert flag is not None
    assert int(flag["value"]) == 1


def test_pause_blocks_start_investigation(client, repos, migrated_db_conn):
    """When paused, POST /api/conversations/{id}/start-investigation returns 503."""
    conv_id = _seed(repos)

    # Set the pause flag directly.
    migrated_db_conn.execute(
        "INSERT OR REPLACE INTO feature_flags (flag, value, reason, set_at) "
        "VALUES ('production_paused', 1, 'test', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))"
    )

    resp = client.post(
        f"/api/conversations/{conv_id}/start-investigation",
        json={
            "target_url": "http://q017.local",
            "scope": ["prompt-injection"],
            "hands_off": True,
        },
        headers={"X-User-Id": "q017@example.com"},
    )
    assert resp.status_code == 503, (
        f"Expected 503 when production_paused, got {resp.status_code}: {resp.text}"
    )


def test_unpause_endpoint_clears_flag(client, migrated_db_conn):
    """POST /api/internal/calibration/unpause must clear the pause flag."""
    migrated_db_conn.execute(
        "INSERT OR REPLACE INTO feature_flags (flag, value, reason, set_at) "
        "VALUES ('production_paused', 1, 'test', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))"
    )

    resp = client.post("/api/internal/calibration/unpause")
    assert resp.status_code == 200

    flag = migrated_db_conn.execute(
        "SELECT value FROM feature_flags WHERE flag='production_paused'"
    ).fetchone()
    assert flag is None or int(flag["value"]) == 0

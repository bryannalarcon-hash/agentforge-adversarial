"""Shared fixtures for the V1–V15 unit-test suite.

Re-uses the project-level `migrated_db_conn` fixture (gives us cost_ledger
triggers + the findings/run_reports tables for V3/V5/V9/V11/V12/V13)
and adds:

  * `runtime_dir`  — a fresh tmp_path for `<reports/>`, `<run-reports/>`.
  * `populated_run` — inserts one run row so V3/V5/V9 have a target.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest


@pytest.fixture
def runtime_dir(tmp_path: Path) -> Path:
    """A fresh data/ root the verifier should treat as its runtime tree."""
    root = tmp_path / "runtime"
    (root / "reports").mkdir(parents=True, exist_ok=True)
    (root / "run-reports").mkdir(parents=True, exist_ok=True)
    (root / "recon").mkdir(parents=True, exist_ok=True)
    return root


@pytest.fixture
def populated_run(migrated_db_conn: sqlite3.Connection):
    """Seed users/conversation/target/run rows so V3/V5/V9 have an integer
    `run_id` to key off.

    Returns a small bundle: {"run_pk": int, "run_id": str, "conn": Connection}.
    """
    from agentforge.db import (
        ConversationsRepository,
        RunsRepository,
        TargetVersionsRepository,
        UsersRepository,
    )
    conn = migrated_db_conn
    uid = UsersRepository(conn=conn).create(email="vchk@example.com").user.id
    cid = ConversationsRepository(conn=conn).create(user_id=uid).id
    tv = TargetVersionsRepository(conn=conn).add(
        target_url="http://t.local", image_tag="t:1"
    )
    run_id = "RUN-20260101-0001"
    run_pk = RunsRepository(conn=conn).create(
        run_id=run_id, conversation_id=cid, target_version_id=tv.id
    ).id
    return {"run_pk": run_pk, "run_id": run_id, "conn": conn}

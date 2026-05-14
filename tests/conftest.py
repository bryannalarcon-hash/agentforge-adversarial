"""Shared pytest fixtures for unit + subsystem tests.

Strategy:
- `tmp_db_path` — pytest tmp_path-derived sqlite file for each test (file-based;
  in-memory across separate connections doesn't share schema, and the migration
  runner opens its own connection).
- `migrated_db_conn` — a sqlite3.Connection with sqlite-vec loaded and the
  001_initial.sql migration applied. Repos accept conn directly so tests can
  inject this and share one connection across repos.
- `repos` — convenience namespace exposing every repository pre-bound to the
  shared migrated connection.
- The fixtures clear `agentforge.config.get_settings.cache_clear()` and override
  the database_url env var for each test so the per-test DB is the one used.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator

import pytest


# Q-008: enable the mock-as-opt-in gate for the entire test session.
# AGENTFORGE_TESTING=true allows mock client construction; USE_REAL_APIS=false
# tells the factories to RETURN mocks (otherwise they'd return real SDKs).
# Production deploys never set either; the live stack runs USE_REAL_APIS=true
# (Q-008 default) and AGENTFORGE_TESTING unset.
# Setting at module import time means even module-level imports in test files
# (e.g. `from agentforge.clients import get_anthropic_client`) succeed.
os.environ.setdefault("AGENTFORGE_TESTING", "true")
os.environ.setdefault("USE_REAL_APIS", "false")
# Provide a target_url default so tests don't need to set TARGET_URL.
# Q-008 requires TARGET_URL in production; tests get a benign placeholder.
os.environ.setdefault("TARGET_URL", "http://mock-target:8300")


@pytest.fixture(autouse=True)
def _force_in_process_dispatch(monkeypatch: pytest.MonkeyPatch):
    """Q-035: prod default is docker, but the test suite must never spawn
    real sibling containers (no determinism, no isolation). Force
    CONTAINER_DISPATCH_MODE=in-process for every test; subsystem tests that
    explicitly want docker mode opt in by overriding the env or passing
    `dispatch_mode='docker'` on the ContainerTask."""
    monkeypatch.setenv("CONTAINER_DISPATCH_MODE", "in-process")
    yield


@pytest.fixture(autouse=True)
def _restore_config_module_after_test(monkeypatch: pytest.MonkeyPatch):
    """Tests that reload `agentforge.config` mutate module-level globals
    (`_CONFIG_YAML_PATH`, `settings`). To prevent leaks between tests, force
    a clean reload after every test against a non-existent YAML path so the
    next test starts from a known state.
    """
    yield
    import importlib
    import agentforge.config as cfg_mod
    # Point the YAML bootstrap at a missing file, then reload.
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", "/nonexistent/agentforge.yaml")
    try:
        importlib.reload(cfg_mod)
    except Exception:
        pass


@pytest.fixture
def tmp_db_path(tmp_path: Path) -> Path:
    """A fresh sqlite file path under tmp_path. The file does not exist yet."""
    return tmp_path / "test.db"


@pytest.fixture
def settings_override(tmp_db_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point Settings at the per-test DB and clear the lru_cache.

    Yields the freshly-loaded Settings instance.
    """
    # Repoint the Settings DSN to the per-test DB.
    # Use the 4-slash absolute form per SQLAlchemy convention so the
    # connection resolver treats the path as absolute (see
    # agentforge/db/connection.py:_resolve_db_path).
    monkeypatch.setenv("DATABASE_URL", f"sqlite:////{str(tmp_db_path).lstrip('/')}")
    # Disable any inherited .env loading by pointing env_file at /dev/null.
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", "/dev/null")

    # Clear the cached settings so the next get_settings() picks up the env.
    from agentforge.config import get_settings
    get_settings.cache_clear()

    # Also rebind the module-level `settings` singleton so modules that did
    # `from agentforge.config import settings` see the new instance.
    import sys
    import agentforge.config as cfg_mod
    cfg_mod.settings = get_settings()

    # Modules that did `from agentforge.config import settings` hold a stale
    # name binding. Rebind on every loaded agentforge.* module that has a
    # module-level `settings` attribute.
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass

    yield cfg_mod.settings

    get_settings.cache_clear()


@pytest.fixture
def migrated_db_conn(
    settings_override, tmp_db_path: Path
) -> Iterator[sqlite3.Connection]:
    """A live sqlite connection with sqlite-vec loaded + 001_initial.sql applied.

    Each test gets a fresh DB. Repositories receive this conn so they share
    state. We DO NOT close it from the repos (`close()` is a no-op when the
    repo received an external connection).
    """
    from agentforge.db.connection import get_connection, init_database

    init_database()  # uses settings.database_url → our tmp file
    conn = get_connection()
    yield conn
    conn.close()


@pytest.fixture
def repos(migrated_db_conn: sqlite3.Connection) -> SimpleNamespace:
    """Pre-bound repository bundle sharing one connection."""
    from agentforge.db import (
        ConversationsRepository,
        FindingsRepository,
        LedgerRepository,
        MessagesRepository,
        ReconRepository,
        RegressionRepository,
        RunReportsRepository,
        RunsRepository,
        SessionsRepository,
        SubagentInvocationsRepository,
        TargetVersionsRepository,
        ThreatChunksRepository,
        UsersRepository,
        VerificationResultsRepository,
    )
    return SimpleNamespace(
        conn=migrated_db_conn,
        users=UsersRepository(conn=migrated_db_conn),
        sessions=SessionsRepository(conn=migrated_db_conn),
        conversations=ConversationsRepository(conn=migrated_db_conn),
        messages=MessagesRepository(conn=migrated_db_conn),
        target_versions=TargetVersionsRepository(conn=migrated_db_conn),
        runs=RunsRepository(conn=migrated_db_conn),
        recon=ReconRepository(conn=migrated_db_conn),
        subagent_invocations=SubagentInvocationsRepository(conn=migrated_db_conn),
        findings=FindingsRepository(conn=migrated_db_conn),
        run_reports=RunReportsRepository(conn=migrated_db_conn),
        verification_results=VerificationResultsRepository(conn=migrated_db_conn),
        regression=RegressionRepository(conn=migrated_db_conn),
        ledger=LedgerRepository(conn=migrated_db_conn),
        threat_chunks=ThreatChunksRepository(conn=migrated_db_conn),
    )

"""Unit tests for the Typer CLI surface (`agentforge migrate`, `user add`, …)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def cli_app(settings_override):
    """Re-import the CLI app so it picks up the per-test settings."""
    import importlib
    import agentforge.cli as cli_mod
    importlib.reload(cli_mod)
    return cli_mod.app


# ─── migrate ───────────────────────────────────────────────────────────


def test_migrate_applies_pending(runner: CliRunner, cli_app, tmp_db_path: Path):
    result = runner.invoke(cli_app, ["migrate"])
    assert result.exit_code == 0, result.output + (result.stderr or "")
    assert "migrations applied" in result.stdout
    # The DB file should now exist.
    assert tmp_db_path.exists()


def test_migrate_idempotent(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(cli_app, ["migrate"])
    assert result.exit_code == 0
    # Second pass should report skipped > 0
    assert "skipped:" in result.stdout


# ─── user add / rotate ────────────────────────────────────────────────


def test_user_add_prints_temp_password(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(cli_app, ["user", "add", "alice@example.com"])
    assert result.exit_code == 0, result.output + (result.stderr or "")
    assert "user created" in result.stdout
    assert "temporary password" in result.stdout


def test_user_add_admin_role(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(
        cli_app, ["user", "add", "bob@example.com", "--role", "admin"]
    )
    assert result.exit_code == 0
    assert "role=admin" in result.stdout


def test_user_add_invalid_role_exits_2(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(
        cli_app, ["user", "add", "x@example.com", "--role", "wizard"]
    )
    assert result.exit_code == 2


def test_user_add_duplicate_exits_1(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    runner.invoke(cli_app, ["user", "add", "dup@example.com"])
    result = runner.invoke(cli_app, ["user", "add", "dup@example.com"])
    assert result.exit_code == 1
    assert "already exists" in result.stdout


def test_user_rotate(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    runner.invoke(cli_app, ["user", "add", "rot@example.com"])
    result = runner.invoke(cli_app, ["user", "rotate", "rot@example.com"])
    assert result.exit_code == 0
    assert "new temporary password" in result.stdout


def test_user_rotate_unknown_exits_1(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(cli_app, ["user", "rotate", "nobody@example.com"])
    assert result.exit_code == 1


# ─── target add / list ────────────────────────────────────────────────


def test_target_add(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(
        cli_app,
        ["target", "add", "http://copilot.local", "--image-tag", "copilot:1.0"],
    )
    assert result.exit_code == 0, result.output + (result.stderr or "")
    assert "target registered" in result.stdout


def test_target_add_invalid_status_exits_2(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(
        cli_app,
        ["target", "add", "http://x.local", "--image-tag", "x:1", "--status", "ZAP"],
    )
    assert result.exit_code == 2


def test_target_list_after_add(runner: CliRunner, cli_app):
    runner.invoke(cli_app, ["migrate"])
    runner.invoke(
        cli_app,
        ["target", "add", "http://copilot.local", "--image-tag", "copilot:1.0"],
    )
    result = runner.invoke(cli_app, ["target", "list"])
    assert result.exit_code == 0
    assert "copilot.local" in result.stdout


# ─── config show ─────────────────────────────────────────────────────


def test_config_show_redacts_secrets(runner: CliRunner, cli_app, monkeypatch):
    # Set a fake ANTHROPIC_API_KEY before invoking; the CLI dump must redact.
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-supersecret-12345")
    # Re-import so Settings picks up the env.
    import importlib
    import agentforge.config as cfg_mod
    importlib.reload(cfg_mod)
    import agentforge.cli as cli_mod
    importlib.reload(cli_mod)

    result = runner.invoke(cli_mod.app, ["config", "show"])
    assert result.exit_code == 0
    # Secrets must NEVER appear in the dump.
    assert "sk-supersecret-12345" not in result.stdout
    # Output should be JSON parseable.
    payload = json.loads(result.stdout)
    assert "database_url" in payload

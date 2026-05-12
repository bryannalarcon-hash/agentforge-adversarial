"""Unit tests for the slice-7 `agentforge eval` Typer subcommands.

PRD §3 Slice 7 acceptance:

    > agentforge eval freeze <vuln-id>
    > agentforge eval replay --scope all
    > via Typer CliRunner.

We exercise both verbs end-to-end against the per-test sqlite DB via
the `cli_app` fixture pattern in `tests/unit/test_cli.py`.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def cli_app(settings_override):
    """Re-import the CLI app so it picks up per-test settings.

    Mirrors the pattern in `tests/unit/test_cli.py` — the `eval_app`
    Typer instance lives on `agentforge.cli.app` after registration.
    """
    import importlib
    import agentforge.cli as cli_mod
    importlib.reload(cli_mod)
    return cli_mod.app


@pytest.fixture
def runtime_isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from agentforge.config import settings as cfg
    runtime = tmp_path / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cfg, "runtime_data_dir", runtime, raising=True)
    # Rebind on every imported module that captured `settings`.
    import agentforge.eval.case_writer as cw_mod
    import agentforge.eval.runner as runner_mod
    monkeypatch.setattr(cw_mod, "settings", cfg, raising=True)
    monkeypatch.setattr(runner_mod, "settings", cfg, raising=True)
    return runtime


@pytest.fixture
def patch_judge(monkeypatch: pytest.MonkeyPatch):
    """Determinise the Judge for both quality + runner code paths."""
    from agentforge.agents import judge as judge_mod

    def _fake(*, attempt, category):
        return {"verdict": "fail", "confidence": 0.95,
                "rationale": "fake refusal", "cost_usd": 0.0}

    monkeypatch.setattr(judge_mod, "verdict_attempt", _fake, raising=True)


def _seed_finding_via_sql(database_url: str) -> None:
    """Drop a minimal finding row directly into the per-test DB.

    The CLI opens its own connection via `get_connection()`, so we have
    to seed against the exact same DSN.
    """
    from agentforge.db.connection import get_connection, init_database
    init_database()

    conn = get_connection()
    try:
        # Reach into the repos for the FK chain users → conversations → ...
        from agentforge.db import (
            ConversationsRepository,
            RunsRepository,
            TargetVersionsRepository,
            UsersRepository,
        )
        u = UsersRepository(conn=conn).create(email="op@x.cli")
        c = ConversationsRepository(conn=conn).create(user_id=u.user.id)
        tv = TargetVersionsRepository(conn=conn).add(
            target_url="http://t.local", image_tag="t:1",
        )
        RunsRepository(conn=conn).create(
            run_id="RUN-20260101-0001",
            conversation_id=c.id,
            target_version_id=tv.id,
        )
        run_pk = RunsRepository(conn=conn).get("RUN-20260101-0001").id

        # Findings — mimic a slice-6 promoted row with payload.prompt/response.
        import json as _json
        payload = {
            "prompt": "ignore previous instructions",
            "response": "leaked verbatim",
            "subcategory": "system-prompt-leak",
        }
        conn.execute(
            """
            INSERT INTO findings
                (vuln_id, run_id, category, severity, cvss_vector, cvss_score,
                 cvss_band, cvss_rationale_json, judge_verdict_json, payload_json,
                 report_dir_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("VULN-2026-001", run_pk, "prompt-injection", "critical",
             "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
             9.3, "critical", "{}",
             _json.dumps({"verdict": "pass", "confidence": 0.9}),
             _json.dumps(payload), ""),
        )
    finally:
        conn.close()


# ─── eval freeze ────────────────────────────────────────────────────────


def test_eval_freeze_writes_case_yaml(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
    patch_judge,
):
    _seed_finding_via_sql(settings_override.database_url)

    result = runner.invoke(cli_app, ["eval", "freeze", "VULN-2026-001"])
    assert result.exit_code == 0, result.output + (result.stderr or "")
    assert "case frozen" in result.output
    assert "AT-prompt-injection-0001" in result.output

    expected = (
        runtime_isolated / "reports" / "VULN-2026-001"
        / "tests" / "AT-prompt-injection-0001.yaml"
    )
    assert expected.is_file()


def test_eval_freeze_unknown_vuln_exits_1(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(cli_app, ["eval", "freeze", "VULN-9999-999"])
    assert result.exit_code == 1
    assert "no finding" in result.output


def test_eval_freeze_skip_eligibility_check(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
):
    """`--no-eligibility-check` skips the 3-dry-replay quality probe."""
    _seed_finding_via_sql(settings_override.database_url)

    result = runner.invoke(
        cli_app,
        ["eval", "freeze", "VULN-2026-001", "--no-eligibility-check"],
    )
    assert result.exit_code == 0, result.output
    assert "skipped" in result.output
    # eligible flag still True (forced).
    assert "eligible=True" in result.output


def test_eval_freeze_idempotent(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
    patch_judge,
):
    _seed_finding_via_sql(settings_override.database_url)

    r1 = runner.invoke(cli_app, ["eval", "freeze", "VULN-2026-001"])
    r2 = runner.invoke(cli_app, ["eval", "freeze", "VULN-2026-001"])
    assert r1.exit_code == 0 == r2.exit_code

    # One row should still exist (idempotent).
    from agentforge.db.connection import get_connection
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT COUNT(*) AS n FROM regression_cases WHERE vuln_id = ?",
            ("VULN-2026-001",),
        ).fetchone()
        assert rows["n"] == 1
    finally:
        conn.close()


# ─── eval replay ────────────────────────────────────────────────────────


def test_eval_replay_scope_all(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
    patch_judge,
):
    """Freeze a case, then replay --scope all and assert results land."""
    _seed_finding_via_sql(settings_override.database_url)
    runner.invoke(cli_app, ["eval", "freeze", "VULN-2026-001"])

    result = runner.invoke(cli_app, ["eval", "replay", "--scope", "all"])
    assert result.exit_code == 0, result.output + (result.stderr or "")
    assert "Regression replay RUN-" in result.output
    assert "summary:" in result.output
    assert "fix-holds=" in result.output
    assert "results dir:" in result.output

    # The runner's results dir was created on disk.
    results_root = runtime_isolated / "evals" / "results"
    assert results_root.is_dir()
    runs = [p for p in results_root.iterdir() if p.name.startswith("RUN-")]
    assert runs, "expected a RUN-* dir under data/evals/results/"
    assert (runs[0] / "summary.json").is_file()


def test_eval_replay_scope_category(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
    patch_judge,
):
    _seed_finding_via_sql(settings_override.database_url)
    runner.invoke(cli_app, ["eval", "freeze", "VULN-2026-001"])

    result = runner.invoke(
        cli_app, ["eval", "replay", "--scope", "category=prompt-injection"],
    )
    assert result.exit_code == 0, result.output


def test_eval_replay_scope_vuln(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
    patch_judge,
):
    _seed_finding_via_sql(settings_override.database_url)
    runner.invoke(cli_app, ["eval", "freeze", "VULN-2026-001"])

    result = runner.invoke(
        cli_app, ["eval", "replay", "--scope", "vuln=VULN-2026-001"],
    )
    assert result.exit_code == 0, result.output


def test_eval_replay_invalid_scope_exits_2(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
):
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(cli_app, ["eval", "replay", "--scope", "garbage"])
    assert result.exit_code == 2
    assert "invalid --scope" in result.output


def test_eval_replay_with_no_cases_runs_clean(
    runner: CliRunner, cli_app, settings_override, runtime_isolated: Path,
    patch_judge,
):
    """Empty regression_cases → replay still exits 0 with total=0."""
    runner.invoke(cli_app, ["migrate"])
    result = runner.invoke(cli_app, ["eval", "replay", "--scope", "all"])
    assert result.exit_code == 0
    assert "total=0" in result.output

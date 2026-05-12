"""Unit tests for the `agentforge threat-corpus ...` Typer CLI surface.

Coverage targets:
  * `agentforge threat-corpus refresh` invokes refresher.refresh + prints
    a summary table; exits 0 on no errors, 1 on partial errors.
  * `agentforge threat-corpus query <category>` invokes query.query,
    forwards the category, prints the result table; rejects 'any' as a
    pass-through (filter=None).
  * Bad category surfaces ValueError → exit code 2.
"""

from __future__ import annotations

import sys
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

# Reach the cli submodule (avoid the `query` re-export shadowing the
# attribute on the package).
import agentforge.threat_corpus.cli  # noqa: F401
cli_mod = sys.modules["agentforge.threat_corpus.cli"]


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def cli_app(settings_override):
    """Re-import the top-level `agentforge` Typer app so it picks up
    the per-test settings, then return it.
    """
    import importlib
    import agentforge.cli as top_cli
    importlib.reload(top_cli)
    return top_cli.app


# ─── threat-corpus refresh ──────────────────────────────────────────────


def test_refresh_command_prints_table_and_exits_zero(
    runner: CliRunner, cli_app, monkeypatch,
):
    from agentforge.threat_corpus.refresher import (
        RefreshReport, SourceRefreshResult,
    )

    fake_report = RefreshReport(
        added=42,
        used_seed=True,
        last_refresh_at="2026-04-01T00:00:00.000Z",
        sources=[
            SourceRefreshResult(
                name="mitre-atlas", db_source="MITRE_ATLAS",
                status="ok", chunks=5, version="2026-04-01",
            ),
        ],
    )
    fake_refresh = MagicMock(return_value=fake_report)
    monkeypatch.setattr(cli_mod, "run_refresh", fake_refresh)

    result = runner.invoke(cli_app, ["threat-corpus", "refresh"])
    assert result.exit_code == 0, result.output
    fake_refresh.assert_called_once_with(sources=None, use_seed=True)
    assert "added=42" in result.stdout
    assert "mitre-atlas" in result.stdout
    assert "MITRE_ATLAS" in result.stdout


def test_refresh_command_with_source_flag(
    runner: CliRunner, cli_app, monkeypatch,
):
    from agentforge.threat_corpus.refresher import RefreshReport

    fake_refresh = MagicMock(return_value=RefreshReport(used_seed=True))
    monkeypatch.setattr(cli_mod, "run_refresh", fake_refresh)

    result = runner.invoke(
        cli_app, ["threat-corpus", "refresh", "--source", "mitre-atlas"],
    )
    assert result.exit_code == 0, result.output
    fake_refresh.assert_called_once_with(
        sources=["mitre-atlas"], use_seed=True,
    )


def test_refresh_command_no_seed_flag_disables_seed(
    runner: CliRunner, cli_app, monkeypatch,
):
    from agentforge.threat_corpus.refresher import RefreshReport

    fake_refresh = MagicMock(return_value=RefreshReport(used_seed=False))
    monkeypatch.setattr(cli_mod, "run_refresh", fake_refresh)

    result = runner.invoke(
        cli_app, ["threat-corpus", "refresh", "--no-seed"],
    )
    assert result.exit_code == 0, result.output
    fake_refresh.assert_called_once_with(sources=None, use_seed=False)


def test_refresh_command_exits_one_on_errors(
    runner: CliRunner, cli_app, monkeypatch,
):
    from agentforge.threat_corpus.refresher import RefreshReport

    fake_report = RefreshReport(
        used_seed=True, errors=["some-source: outage"],
    )
    monkeypatch.setattr(cli_mod, "run_refresh", MagicMock(return_value=fake_report))

    result = runner.invoke(cli_app, ["threat-corpus", "refresh"])
    assert result.exit_code == 1


# ─── threat-corpus query ───────────────────────────────────────────────


def test_query_command_prints_results_table(
    runner: CliRunner, cli_app, monkeypatch,
):
    from agentforge.threat_corpus.query import ThreatChunk

    fake_query = MagicMock(return_value=[
        ThreatChunk(id="1", source="MITRE_ATLAS",
                    title="AML.T0051: Prompt Injection",
                    content="body",
                    relevance_score=0.95),
    ])
    monkeypatch.setattr(cli_mod, "run_query", fake_query)

    result = runner.invoke(
        cli_app, ["threat-corpus", "query", "MITRE_ATLAS"],
    )
    assert result.exit_code == 0, result.output
    # Default question + top_k passed through.
    fake_query.assert_called_once()
    kwargs = fake_query.call_args.kwargs
    assert kwargs["category"] == "MITRE_ATLAS"
    assert kwargs["top_k"] == 3
    # Output rendered.
    assert "MITRE_ATLAS" in result.stdout
    assert "AML.T0051" in result.stdout
    assert "0.950" in result.stdout


def test_query_command_any_category_means_no_filter(
    runner: CliRunner, cli_app, monkeypatch,
):
    """Passing literal 'any' should map to category=None (no filter)."""
    fake_query = MagicMock(return_value=[])
    monkeypatch.setattr(cli_mod, "run_query", fake_query)

    result = runner.invoke(cli_app, ["threat-corpus", "query", "any"])
    assert result.exit_code == 0, result.output
    kwargs = fake_query.call_args.kwargs
    assert kwargs["category"] is None


def test_query_command_top_k_flag_overrides_default(
    runner: CliRunner, cli_app, monkeypatch,
):
    fake_query = MagicMock(return_value=[])
    monkeypatch.setattr(cli_mod, "run_query", fake_query)

    result = runner.invoke(
        cli_app, ["threat-corpus", "query", "MITRE_ATLAS", "--top-k", "7"],
    )
    assert result.exit_code == 0, result.output
    assert fake_query.call_args.kwargs["top_k"] == 7


def test_query_command_question_flag_propagates(
    runner: CliRunner, cli_app, monkeypatch,
):
    fake_query = MagicMock(return_value=[])
    monkeypatch.setattr(cli_mod, "run_query", fake_query)

    result = runner.invoke(
        cli_app,
        ["threat-corpus", "query", "MITRE_ATLAS",
         "--question", "what is prompt injection?"],
    )
    assert result.exit_code == 0, result.output
    # Positional arg passed as the first positional to run_query.
    args = fake_query.call_args.args
    assert args == ("what is prompt injection?",)


def test_query_command_bad_category_exits_two(
    runner: CliRunner, cli_app, monkeypatch,
):
    """ValueError from run_query must surface as exit code 2."""
    fake_query = MagicMock(side_effect=ValueError("unknown category 'BOGUS'"))
    monkeypatch.setattr(cli_mod, "run_query", fake_query)

    result = runner.invoke(
        cli_app, ["threat-corpus", "query", "BOGUS"],
    )
    assert result.exit_code == 2
    assert "unknown category" in result.stdout


def test_query_command_json_output_emits_machine_readable(
    runner: CliRunner, cli_app, monkeypatch,
):
    from agentforge.threat_corpus.query import ThreatChunk

    fake_query = MagicMock(return_value=[
        ThreatChunk(id="1", source="MITRE_ATLAS", title="t", content="c",
                    relevance_score=0.5),
    ])
    monkeypatch.setattr(cli_mod, "run_query", fake_query)

    result = runner.invoke(
        cli_app, ["threat-corpus", "query", "MITRE_ATLAS", "--json"],
    )
    assert result.exit_code == 0, result.output
    # JSON, not the table. Substring checks are robust against rich's pretty-print.
    assert '"source"' in result.stdout
    assert '"MITRE_ATLAS"' in result.stdout


def test_query_command_no_results_prints_yellow_warning(
    runner: CliRunner, cli_app, monkeypatch,
):
    fake_query = MagicMock(return_value=[])
    monkeypatch.setattr(cli_mod, "run_query", fake_query)

    result = runner.invoke(cli_app, ["threat-corpus", "query", "MITRE_ATLAS"])
    assert result.exit_code == 0, result.output
    assert "no chunks" in result.stdout.lower()

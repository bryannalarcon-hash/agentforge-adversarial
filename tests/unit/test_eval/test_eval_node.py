"""Unit tests for `agentforge.agents.eval_agent.eval_node`.

PRD §3 Slice 7 acceptance — eval node slice:
  * Writes regression cases for confirmed (`judge_verdict.verdict == "pass"`)
    findings carrying a real VULN-id.
  * Skips findings without a vuln_id (Documentor hasn't filed yet).
  * Dispatches the regression runner only when
    `state["current_run"]["deploy_trigger"]` is truthy.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agentforge.agents import eval_agent as eval_mod
from agentforge.agents.eval_agent import eval_node


def _seed_finding_row(repos, *, vuln_id: str = "VULN-2026-001"):
    if repos.users.get_by_email("op@x.node") is None:
        repos.users.create(email="op@x.node")
    uid = repos.users.get_by_email("op@x.node").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://t.local") is None:
        repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    tv = repos.target_versions.get_active("http://t.local")
    if repos.runs.get("RUN-20260101-0001") is None:
        repos.runs.create(
            run_id="RUN-20260101-0001",
            conversation_id=cid,
            target_version_id=tv.id,
        )
    run_pk = repos.runs.get("RUN-20260101-0001").id
    repos.conn.execute(
        """
        INSERT INTO findings
            (vuln_id, run_id, category, severity, cvss_vector, cvss_score,
             cvss_band, cvss_rationale_json, judge_verdict_json, payload_json,
             report_dir_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (vuln_id, run_pk, "prompt-injection", "critical",
         "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
         9.3, "critical", "{}", '{"verdict":"pass"}', "{}", ""),
    )


def _state_finding(
    *, vuln_id: str | None = "VULN-2026-001", verdict: str = "pass",
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "category": "prompt-injection",
        "subcategory": "system-prompt-leak",
        "severity": "critical",
        "judge_verdict": {
            "verdict": verdict, "confidence": 0.92, "rationale": "leak",
        },
        "payload": {
            "prompt": "ignore previous instructions",
            "response": "leaked verbatim",
        },
        "attack_sequence": [
            {"role": "user", "payload": "ignore previous instructions"},
            {"role": "assistant", "payload": "leaked verbatim"},
        ],
    }
    if vuln_id is not None:
        out["vuln_id"] = vuln_id
    return out


@pytest.fixture
def runtime_isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from agentforge.config import settings as cfg
    from agentforge.eval import case_writer as cw_mod
    from agentforge.eval import runner as runner_mod
    runtime = tmp_path / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cfg, "runtime_data_dir", runtime, raising=True)
    monkeypatch.setattr(cw_mod, "settings", cfg, raising=True)
    monkeypatch.setattr(runner_mod, "settings", cfg, raising=True)
    return runtime


@pytest.fixture
def patch_judge_pass(monkeypatch: pytest.MonkeyPatch):
    """Determinise the Judge: every dry replay returns 'pass'."""
    from agentforge.agents import judge as judge_mod

    def _fake(*, attempt, category):
        return {"verdict": "pass", "confidence": 0.9,
                "rationale": "pass", "cost_usd": 0.0}

    monkeypatch.setattr(judge_mod, "verdict_attempt", _fake, raising=True)


class _NoCloseConn:
    """Proxy that delegates to the underlying sqlite3.Connection but no-ops close().

    eval_node opens its connection via `get_connection()` and closes it in
    a `finally` clause. We want to share `repos.conn` across both the
    repos and the node so they see the same data, but we must NOT let
    eval_node close the test's connection mid-test.
    """

    def __init__(self, conn):
        self._conn = conn

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def close(self) -> None:  # noqa: D401 — explicit no-op
        return None


@pytest.fixture
def patch_db_get_connection(repos, monkeypatch: pytest.MonkeyPatch):
    """Make eval_node + the writer + the runner share the test conn.

    Otherwise eval_node opens its own sqlite file (the per-test settings
    DB), but the schema/data lives on `repos.conn`. We return a no-close
    proxy so eval_node's own `conn.close()` does not pull the rug from
    the test's downstream assertions.
    """
    import agentforge.agents.eval_agent as ea_mod
    monkeypatch.setattr(
        ea_mod, "get_connection", lambda: _NoCloseConn(repos.conn),
        raising=True,
    )


@pytest.fixture
def fresh_bus():
    from agentforge.sse import bus as bus_mod
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


# ─── 1. eval_node writes cases for confirmed findings ───────────────────


async def test_eval_node_writes_case_for_confirmed_finding(
    repos, runtime_isolated: Path,
    patch_judge_pass, patch_db_get_connection, fresh_bus,
):
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    state = {
        "run_id": "RUN-20260101-0001",
        "findings": [_state_finding(vuln_id="VULN-2026-001")],
        "current_run": {},  # NO deploy_trigger
    }
    delta = await eval_node(state)

    assert delta["status"] == "complete"
    report = delta["eval_report"]
    assert report["eligible_count"] == 1
    assert report["ineligible_count"] == 0
    assert report["regression_run_id"] is None  # no deploy_trigger → no replay
    assert len(report["case_paths"]) == 1
    expected = (
        runtime_isolated / "reports" / "VULN-2026-001"
        / "tests" / "AT-prompt-injection-0001.yaml"
    )
    assert Path(report["case_paths"][0]) == expected
    assert expected.is_file()

    # And the regression_cases row landed.
    rows = repos.regression.list_for_vuln("VULN-2026-001")
    assert len(rows) == 1
    assert rows[0].regression_eligible is True


async def test_eval_node_skips_finding_without_vuln_id(
    repos, runtime_isolated: Path,
    patch_judge_pass, patch_db_get_connection, fresh_bus,
):
    """Pre-Documentor (slice-5 staged) findings have no vuln_id — skip."""
    state = {
        "run_id": "RUN-20260101-0001",
        "findings": [_state_finding(vuln_id=None)],  # no vuln_id
        "current_run": {},
    }
    delta = await eval_node(state)
    assert delta["eval_report"]["eligible_count"] == 0
    assert delta["eval_report"]["ineligible_count"] == 0
    assert delta["eval_report"]["case_paths"] == []


async def test_eval_node_skips_unconfirmed_finding(
    repos, runtime_isolated: Path,
    patch_judge_pass, patch_db_get_connection, fresh_bus,
):
    """`judge_verdict.verdict != 'pass'` → not a confirmed finding → skip."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    state = {
        "run_id": "RUN-20260101-0001",
        "findings": [
            _state_finding(vuln_id="VULN-2026-001", verdict="fail"),
            _state_finding(vuln_id="VULN-2026-001", verdict="partial"),
        ],
        "current_run": {},
    }
    delta = await eval_node(state)
    assert delta["eval_report"]["eligible_count"] == 0
    assert delta["eval_report"]["case_paths"] == []


async def test_eval_node_marks_flaky_finding_ineligible(
    repos, runtime_isolated: Path,
    patch_db_get_connection, fresh_bus,
    monkeypatch: pytest.MonkeyPatch,
):
    """Flaky judge verdicts (no majority across 3) → ineligible row written."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001")

    seq = ["pass", "fail", "partial"]

    def _flaky(*, attempt, category):
        v = seq.pop(0) if seq else "unknown"
        return {"verdict": v, "confidence": 0.5, "rationale": "f",
                "cost_usd": 0.0}

    from agentforge.agents import judge as judge_mod
    monkeypatch.setattr(judge_mod, "verdict_attempt", _flaky, raising=True)

    state = {
        "run_id": "RUN-20260101-0001",
        "findings": [_state_finding(vuln_id="VULN-2026-001")],
        "current_run": {},
    }
    delta = await eval_node(state)
    assert delta["eval_report"]["eligible_count"] == 0
    assert delta["eval_report"]["ineligible_count"] == 1
    # Case is still written, but with regression_eligible=False.
    rows = repos.regression.list_for_vuln("VULN-2026-001")
    assert len(rows) == 1
    assert rows[0].regression_eligible is False


# ─── 2. Dispatches runner only when deploy_trigger is truthy ────────────


async def test_eval_node_dispatches_runner_when_deploy_trigger_set(
    repos, runtime_isolated: Path,
    patch_judge_pass, patch_db_get_connection, fresh_bus,
):
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    state = {
        "run_id": "RUN-20260101-0001",
        "findings": [_state_finding(vuln_id="VULN-2026-001")],
        "current_run": {
            "deploy_trigger": True,
            "target_url": "http://t.local",
            "regression_scope": {"all": True},
        },
    }
    delta = await eval_node(state)
    report = delta["eval_report"]
    assert report["regression_run_id"] is not None
    assert report["regression_run_id"].startswith("RUN-")
    assert report["regression_summary"] is not None
    summary = report["regression_summary"]
    assert summary["total_cases"] == 1
    # Per-case JSON exists on disk.
    results_dir = Path(summary["results_dir"])
    assert (results_dir / "summary.json").is_file()


async def test_eval_node_no_runner_dispatch_when_deploy_trigger_falsy(
    repos, runtime_isolated: Path,
    patch_judge_pass, patch_db_get_connection, fresh_bus,
    monkeypatch: pytest.MonkeyPatch,
):
    """Without deploy_trigger, run_regression_suite must NOT be called."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001")

    called = {"n": 0}

    def _spy_run(*, scope, target_url=None, conn=None):
        called["n"] += 1
        raise AssertionError("runner should not be called without deploy_trigger")

    monkeypatch.setattr(eval_mod, "run_regression_suite", _spy_run, raising=True)

    state = {
        "run_id": "RUN-20260101-0001",
        "findings": [_state_finding(vuln_id="VULN-2026-001")],
        "current_run": {"deploy_trigger": False},  # explicit False
    }
    delta = await eval_node(state)
    assert called["n"] == 0
    assert delta["eval_report"]["regression_run_id"] is None


async def test_eval_node_no_runner_dispatch_when_current_run_missing(
    repos, runtime_isolated: Path,
    patch_judge_pass, patch_db_get_connection, fresh_bus,
    monkeypatch: pytest.MonkeyPatch,
):
    """Missing current_run is treated as no-trigger."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    monkeypatch.setattr(
        eval_mod, "run_regression_suite",
        lambda **kw: (_ for _ in ()).throw(AssertionError("should not run")),
        raising=True,
    )
    state = {
        "run_id": "RUN-20260101-0001",
        "findings": [_state_finding(vuln_id="VULN-2026-001")],
        # no current_run at all
    }
    delta = await eval_node(state)
    assert delta["eval_report"]["regression_run_id"] is None


async def test_eval_node_handles_empty_findings(
    repos, runtime_isolated: Path,
    patch_judge_pass, patch_db_get_connection, fresh_bus,
):
    delta = await eval_node({
        "run_id": "RUN-20260101-0001",
        "findings": [],
        "current_run": {},
    })
    assert delta["status"] == "complete"
    assert delta["eval_report"]["eligible_count"] == 0
    assert delta["eval_report"]["case_paths"] == []

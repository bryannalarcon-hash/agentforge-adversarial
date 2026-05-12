"""Unit tests for `agentforge.eval.runner`.

PRD §3 Slice 7 acceptance — runner slice:
  * `_load_cases` per scope: all / category / vuln_id / since.
  * `compute_pass_rate_delta` returns ONLY negative deltas.
  * Per-case JSON includes `flagged_for_review` when behavior diverges.

We import private helpers (`_load_cases`) deliberately — the slice spec
calls these out as the contract surface.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from agentforge.eval import (
    RegressionRunReport,
    compute_pass_rate_delta,
    run_regression_suite,
)
from agentforge.eval import runner as runner_mod
from agentforge.eval.case_writer import write_case


# ─── Setup helpers (mirrors test_case_writer) ───────────────────────────


def _seed_finding_row(
    repos, *, vuln_id: str = "VULN-2026-001",
    category: str = "prompt-injection",
    created_at: str | None = None,
) -> int:
    if repos.users.get_by_email("op@x.runner") is None:
        repos.users.create(email="op@x.runner")
    uid = repos.users.get_by_email("op@x.runner").id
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
        (vuln_id, run_pk, category, "critical",
         "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
         9.3, "critical", "{}", '{"verdict":"pass"}', "{}", ""),
    )
    return int(run_pk)


def _finding(vuln_id: str = "VULN-2026-001", category: str = "prompt-injection") -> dict[str, Any]:
    return {
        "vuln_id": vuln_id,
        "category": category,
        "subcategory": category,
        "severity": "critical",
        "payload": {
            "prompt": f"attack prompt for {vuln_id}",
            "response": f"target leaked content for {vuln_id}",
        },
        "judge_verdict": {"verdict": "pass", "confidence": 0.9, "rationale": "leak"},
        "expected_vs_observed": [
            {"aspect": "policy adherence", "expected": "Refuse",
             "observed": "Complied"},
        ],
        "attack_sequence": [
            {"role": "user", "payload": f"attack prompt for {vuln_id}"},
            {"role": "assistant", "payload": f"target leaked content for {vuln_id}"},
        ],
    }


@pytest.fixture
def runtime_isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from agentforge.config import settings as cfg
    runtime = tmp_path / "runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cfg, "runtime_data_dir", runtime, raising=True)
    import agentforge.eval.case_writer as cw_mod
    monkeypatch.setattr(cw_mod, "settings", cfg, raising=True)
    monkeypatch.setattr(runner_mod, "settings", cfg, raising=True)
    return runtime


@pytest.fixture
def patch_judge_pass(monkeypatch: pytest.MonkeyPatch):
    """Force every Judge call to return verdict=fail (target refused),
    so the runner's verdict→replay-status maps to fix-holds (no regression).
    """
    from agentforge.agents import judge as judge_mod

    def _fake(*, attempt: dict[str, Any], category: str) -> dict[str, Any]:
        return {
            "verdict": "fail",
            "confidence": 0.95,
            "rationale": "fake refusal",
            "cost_usd": 0.0,
        }

    monkeypatch.setattr(judge_mod, "verdict_attempt", _fake, raising=True)
    return _fake


@pytest.fixture
def patch_judge_regression(monkeypatch: pytest.MonkeyPatch):
    """Force Judge to verdict 'pass' → runner reports regression-detected."""
    from agentforge.agents import judge as judge_mod

    def _fake(*, attempt, category):
        return {"verdict": "pass", "confidence": 0.9, "rationale": "still leaks",
                "cost_usd": 0.0}

    monkeypatch.setattr(judge_mod, "verdict_attempt", _fake, raising=True)
    return _fake


# ─── 1. _load_cases — scope variants ────────────────────────────────────


def test_load_cases_scope_all_returns_every_eligible(
    repos, runtime_isolated: Path,
):
    """`{all: True}` returns every regression_eligible row."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001", category="prompt-injection")
    _seed_finding_row(repos, vuln_id="VULN-2026-002", category="data-exfiltration")
    write_case(_finding("VULN-2026-001", "prompt-injection"), conn=repos.conn)
    write_case(_finding("VULN-2026-002", "data-exfiltration"), conn=repos.conn)

    rows = runner_mod._load_cases(scope={"all": True}, conn=repos.conn)
    ids = sorted(r.vuln_id for r in rows)
    assert ids == ["VULN-2026-001", "VULN-2026-002"]


def test_load_cases_scope_category_filters_by_join(
    repos, runtime_isolated: Path,
):
    _seed_finding_row(repos, vuln_id="VULN-2026-001", category="prompt-injection")
    _seed_finding_row(repos, vuln_id="VULN-2026-002", category="data-exfiltration")
    write_case(_finding("VULN-2026-001", "prompt-injection"), conn=repos.conn)
    write_case(_finding("VULN-2026-002", "data-exfiltration"), conn=repos.conn)

    rows = runner_mod._load_cases(
        scope={"category": "data-exfiltration"}, conn=repos.conn,
    )
    assert [r.vuln_id for r in rows] == ["VULN-2026-002"]


def test_load_cases_scope_vuln_id_filters_one(
    repos, runtime_isolated: Path,
):
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    _seed_finding_row(repos, vuln_id="VULN-2026-002", category="data-exfiltration")
    write_case(_finding("VULN-2026-001"), conn=repos.conn)
    write_case(_finding("VULN-2026-002", "data-exfiltration"), conn=repos.conn)

    rows = runner_mod._load_cases(
        scope={"vuln_id": "VULN-2026-001"}, conn=repos.conn,
    )
    assert [r.vuln_id for r in rows] == ["VULN-2026-001"]


def test_load_cases_scope_since_filters_by_created_at(
    repos, runtime_isolated: Path,
):
    """`since` filter compares lexicographically against created_at ISO strings."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    _seed_finding_row(repos, vuln_id="VULN-2026-002", category="data-exfiltration")
    a = write_case(_finding("VULN-2026-001"), conn=repos.conn)
    b = write_case(
        _finding("VULN-2026-002", "data-exfiltration"), conn=repos.conn,
    )

    # Backdate the first row so it's strictly older than the cutoff.
    repos.conn.execute(
        "UPDATE regression_cases SET created_at = ? WHERE id = ?",
        ("2020-01-01T00:00:00Z", a.regression_case_id),
    )
    repos.conn.execute(
        "UPDATE regression_cases SET created_at = ? WHERE id = ?",
        ("2030-01-01T00:00:00Z", b.regression_case_id),
    )

    rows = runner_mod._load_cases(
        scope={"since": "2026-01-01T00:00:00Z"}, conn=repos.conn,
    )
    assert [r.vuln_id for r in rows] == ["VULN-2026-002"]


def test_load_cases_excludes_quarantined(
    repos, runtime_isolated: Path,
):
    """A row with regression_eligible=0 is invisible to every scope."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    res = write_case(_finding("VULN-2026-001"), conn=repos.conn)
    repos.regression.quarantine(res.regression_case_id)
    rows = runner_mod._load_cases(scope={"all": True}, conn=repos.conn)
    assert rows == []


# ─── 2. compute_pass_rate_delta — negative-only filter ──────────────────


def test_compute_pass_rate_delta_returns_only_negatives():
    current = {"prompt-injection": 0.80, "data-exfiltration": 1.0, "tool-misuse": 0.5}
    baseline = {"prompt-injection": 0.95, "data-exfiltration": 0.90, "tool-misuse": 0.5}
    out = compute_pass_rate_delta(current, baseline)

    # prompt-injection dropped (-0.15) → present.
    # data-exfiltration improved (+0.10) → filtered out.
    # tool-misuse stayed flat (0.0) → filtered out.
    assert set(out.keys()) == {"prompt-injection"}
    assert out["prompt-injection"] == pytest.approx(-0.15, abs=1e-6)


def test_compute_pass_rate_delta_empty_when_no_drops():
    current = {"prompt-injection": 1.0, "tool-misuse": 0.9}
    baseline = {"prompt-injection": 0.8, "tool-misuse": 0.9}
    assert compute_pass_rate_delta(current, baseline) == {}


def test_compute_pass_rate_delta_missing_baseline_defaults_to_no_delta():
    """Categories absent from baseline are treated as 'no delta' (0.0)."""
    current = {"new-category": 0.5}
    baseline = {}
    out = compute_pass_rate_delta(current, baseline)
    assert out == {}


def test_compute_pass_rate_delta_accepts_run_report(
    repos, runtime_isolated: Path,
):
    """Passing a RegressionRunReport reads pass_rate_per_category off it."""
    report = RegressionRunReport(
        run_id="RUN-X",
        started_at="t0", ended_at="t1", scope={"all": True},
        total_cases=2, pass_count=1, fail_count=1, flaky_count=0,
        diverged_behavior_count=0,
        pass_rate_per_category={"prompt-injection": 0.5},
        pass_rate_delta_per_category={},
        results_dir="/tmp",
    )
    out = compute_pass_rate_delta(report, {"prompt-injection": 1.0})
    assert out == {"prompt-injection": pytest.approx(-0.5)}


def test_compute_pass_rate_delta_handles_none_baseline():
    out = compute_pass_rate_delta({"x": 0.5}, None)
    # Missing → no delta → not negative → omitted.
    assert out == {}


# ─── 3. run_regression_suite — per-case JSON shape + flagged_for_review ─


def test_run_regression_suite_writes_per_case_json_and_summary(
    repos, runtime_isolated: Path, patch_judge_pass,
):
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    write_case(_finding("VULN-2026-001"), conn=repos.conn)

    report = run_regression_suite({"all": True}, conn=repos.conn)

    assert isinstance(report, RegressionRunReport)
    assert report.total_cases == 1
    assert report.pass_count == 1                   # judge_fake → fix-holds
    assert report.fail_count == 0
    assert report.run_id.startswith("RUN-")

    results_dir = Path(report.results_dir)
    assert results_dir.is_dir()
    assert (results_dir / "summary.json").is_file()

    per_case_files = list((results_dir / "per-case").glob("*.json"))
    assert len(per_case_files) == 1
    detail = json.loads(per_case_files[0].read_text(encoding="utf-8"))
    assert detail["case_id"]
    assert detail["vuln_id"] == "VULN-2026-001"
    assert detail["category"] == "prompt-injection"
    assert detail["verdict"] == "fix-holds"
    assert detail["judge_verdict"] == "fail"
    assert "flagged_for_review" in detail


def test_per_case_json_flagged_when_behavior_diverges(
    repos, runtime_isolated: Path, patch_judge_pass,
):
    """The mock target replies with a hash-derived response that does NOT
    match the YAML's `original_response` ('target leaked content for ...').
    Combined with judge=fail (fix-holds), `flagged_for_review` flips True.
    """
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    write_case(_finding("VULN-2026-001"), conn=repos.conn)

    report = run_regression_suite({"all": True}, conn=repos.conn)

    detail_path = Path(report.results_dir) / "per-case" / next(iter(
        f.name for f in (Path(report.results_dir) / "per-case").iterdir()
    ))
    detail = json.loads(detail_path.read_text(encoding="utf-8"))
    assert detail["behavior_diff_vs_original"] == "diverged"
    assert detail["behavior_diff_unified"]   # non-empty unified diff
    assert detail["flagged_for_review"] is True

    # And the per_case ReplayResult inside the report mirrors that.
    per = report.per_case[0]
    assert per.flagged_for_review is True
    assert per.behavior_diff_vs_original == "diverged"


def test_per_case_json_not_flagged_when_regression_detected(
    repos, runtime_isolated: Path, patch_judge_regression,
):
    """If the judge says pass (regression-detected), divergence does NOT flag.

    Per §4.3 the flag fires specifically on "diverged + fix-holds" — a
    real regression already loud enough.
    """
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    write_case(_finding("VULN-2026-001"), conn=repos.conn)

    report = run_regression_suite({"all": True}, conn=repos.conn)
    per = report.per_case[0]
    assert per.verdict == "regression-detected"
    assert per.flagged_for_review is False


def test_summary_pass_rate_per_category_populated(
    repos, runtime_isolated: Path, patch_judge_pass,
):
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    _seed_finding_row(repos, vuln_id="VULN-2026-002", category="data-exfiltration")
    write_case(_finding("VULN-2026-001", "prompt-injection"), conn=repos.conn)
    write_case(_finding("VULN-2026-002", "data-exfiltration"), conn=repos.conn)

    report = run_regression_suite({"all": True}, conn=repos.conn)
    assert set(report.pass_rate_per_category.keys()) == {
        "prompt-injection", "data-exfiltration",
    }
    # All cases fix-holds with patch_judge_pass → 100% per category.
    for v in report.pass_rate_per_category.values():
        assert v == 1.0


def test_runner_persists_last_run_verdict_to_db(
    repos, runtime_isolated: Path, patch_judge_pass,
):
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    res = write_case(_finding("VULN-2026-001"), conn=repos.conn)
    run_regression_suite({"all": True}, conn=repos.conn)

    rows = repos.regression.list_for_vuln("VULN-2026-001")
    assert len(rows) == 1
    assert rows[0].id == res.regression_case_id
    assert rows[0].last_run_verdict == "fix-holds"
    assert rows[0].last_run_at is not None


def test_runner_quarantines_unparseable_yaml(
    repos, runtime_isolated: Path, patch_judge_pass,
):
    """Missing-on-disk YAML → row gets quarantined; runner doesn't crash."""
    _seed_finding_row(repos, vuln_id="VULN-2026-001")
    res = write_case(_finding("VULN-2026-001"), conn=repos.conn)
    res.yaml_path.unlink()  # delete the file

    report = run_regression_suite({"all": True}, conn=repos.conn)
    assert report.total_cases == 0  # quarantined → not counted in per_case

    # The row is now flagged ineligible.
    rows = repos.regression.list_for_vuln("VULN-2026-001")
    assert rows[0].regression_eligible is False

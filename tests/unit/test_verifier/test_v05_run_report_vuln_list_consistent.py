"""V5 — run_report_vuln_list_consistent. MD VULN-set must equal join-table set."""

from __future__ import annotations

import json

from agentforge.verifier.checks import check_run_report_vuln_list_consistent

from ._helpers import CVSS_HIGH_SCORE, CVSS_HIGH_VECTOR, build_ctx, make_run_report


def _seed(conn, run_pk: int, vuln_ids: list[str]) -> int:
    """Insert a run_reports row + matching findings rows + run_report_vulns rows."""
    for vid in vuln_ids:
        conn.execute(
            """
            INSERT INTO findings (
                vuln_id, run_id, category, subcategory, severity,
                cvss_vector, cvss_score, cvss_band, cvss_rationale_json, status,
                judge_verdict_json, payload_json, report_dir_path,
                discovered_at, fixed_at, filing_approval_state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                vid, run_pk, "prompt-injection", "prompt-injection", "high",
                CVSS_HIGH_VECTOR, CVSS_HIGH_SCORE, "high", json.dumps({"AV": "x"}),
                "open", json.dumps({"verdict": "pass", "confidence": 0.9, "rationale": "r"}),
                json.dumps({}), f"data/reports/{vid}",
                "2026-01-01T00:00:00.000Z", None, "drafted",
            ),
        )
    cur = conn.execute(
        "INSERT INTO run_reports (report_id, run_id, run_status, total_cost_usd, "
        "md_path, json_path) VALUES (?, ?, ?, ?, ?, ?)",
        ("RUN-REPORT-2026-01-01-001", run_pk, "complete", 0.0, "/x.md", "/x.json"),
    )
    rr_id = cur.lastrowid
    for vid in vuln_ids:
        conn.execute(
            "INSERT INTO run_report_vulns (run_report_id, vuln_id, occurrence_type) "
            "VALUES (?, ?, ?)",
            (rr_id, vid, "discovered"),
        )
    return rr_id


def test_v5_passes_when_md_set_equals_db_set(populated_run, runtime_dir):
    conn = populated_run["conn"]
    _seed(conn, populated_run["run_pk"], ["VULN-2026-001"])
    rr = make_run_report(vulns=[{"vuln_id": "VULN-2026-001", "occurrence_type": "discovered"}])
    ctx = build_ctx(
        conn=conn, runtime_data_dir=runtime_dir, run_id_int=populated_run["run_pk"],
    )
    res = check_run_report_vuln_list_consistent(rr, ctx)
    assert res.passed, res.detail


def test_v5_fails_when_md_only_id_present(populated_run, runtime_dir):
    conn = populated_run["conn"]
    _seed(conn, populated_run["run_pk"], ["VULN-2026-001"])
    # MD names two ids but DB join only has one.
    rr = make_run_report(
        vulns=[
            {"vuln_id": "VULN-2026-001", "occurrence_type": "discovered"},
            {"vuln_id": "VULN-2026-777", "occurrence_type": "discovered"},
        ],
    )
    ctx = build_ctx(
        conn=conn, runtime_data_dir=runtime_dir, run_id_int=populated_run["run_pk"],
    )
    res = check_run_report_vuln_list_consistent(rr, ctx)
    assert not res.passed
    assert "VULN-2026-777" in res.detail["in_md_only"]

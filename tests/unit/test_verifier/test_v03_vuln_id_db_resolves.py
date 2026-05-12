"""V3 — vuln_id_db_resolves. Cited VULN-IDs must exist in `findings`."""

from __future__ import annotations

import json

from agentforge.verifier.checks import check_vuln_id_db_resolves

from ._helpers import CVSS_HIGH_SCORE, CVSS_HIGH_VECTOR, build_ctx, make_run_report


def _insert_finding(conn, vuln_id: str, run_pk: int) -> None:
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
            vuln_id, run_pk, "prompt-injection", "prompt-injection", "high",
            CVSS_HIGH_VECTOR, CVSS_HIGH_SCORE, "high", json.dumps({"AV": "x"}),
            "open", json.dumps({"verdict": "pass", "confidence": 0.9, "rationale": "r"}),
            json.dumps({}), f"data/reports/{vuln_id}",
            "2026-01-01T00:00:00.000Z", None, "drafted",
        ),
    )


def test_v3_passes_when_all_cited_vulns_exist(populated_run, runtime_dir):
    conn = populated_run["conn"]
    _insert_finding(conn, "VULN-2026-001", populated_run["run_pk"])
    rr = make_run_report(vulns=[{"vuln_id": "VULN-2026-001", "occurrence_type": "discovered"}])
    ctx = build_ctx(conn=conn, runtime_data_dir=runtime_dir)
    res = check_vuln_id_db_resolves(rr, ctx)
    assert res.passed, res.detail


def test_v3_fails_when_cited_vuln_missing(populated_run, runtime_dir):
    conn = populated_run["conn"]
    rr = make_run_report(
        vulns=[{"vuln_id": "VULN-2026-999", "occurrence_type": "discovered"}],
    )
    ctx = build_ctx(conn=conn, runtime_data_dir=runtime_dir)
    res = check_vuln_id_db_resolves(rr, ctx)
    assert not res.passed
    assert "VULN-2026-999" in res.detail["missing"]

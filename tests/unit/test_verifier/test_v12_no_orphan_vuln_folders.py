"""V12 — no_orphan_vuln_folders. set(VULN folders) == set(findings.vuln_id)."""

from __future__ import annotations

import json

from agentforge.verifier.checks import check_no_orphan_vuln_folders

from ._helpers import CVSS_HIGH_SCORE, CVSS_HIGH_VECTOR, build_ctx, seed_vuln_folder


def _insert_finding(conn, vuln_id: str, run_pk: int) -> None:
    conn.execute(
        "INSERT INTO findings (vuln_id, run_id, category, subcategory, severity, "
        "cvss_vector, cvss_score, cvss_band, cvss_rationale_json, status, "
        "judge_verdict_json, payload_json, report_dir_path, discovered_at, "
        "fixed_at, filing_approval_state) VALUES "
        "(?, ?, 'prompt-injection', 'prompt-injection', 'high', ?, ?, 'high', "
        "'{}', 'open', ?, '{}', ?, '2026-01-01T00:00:00Z', NULL, 'drafted')",
        (
            vuln_id, run_pk, CVSS_HIGH_VECTOR, CVSS_HIGH_SCORE,
            json.dumps({"verdict": "pass", "confidence": 0.9, "rationale": "r"}),
            f"data/reports/{vuln_id}",
        ),
    )


def test_v12_passes_when_folder_set_equals_db_set(populated_run, runtime_dir):
    seed_vuln_folder(runtime_dir, "VULN-2026-001")
    _insert_finding(populated_run["conn"], "VULN-2026-001", populated_run["run_pk"])
    ctx = build_ctx(conn=populated_run["conn"], runtime_data_dir=runtime_dir)
    res = check_no_orphan_vuln_folders({}, ctx)
    assert res.passed, res.detail


def test_v12_fails_for_orphan_folder(migrated_db_conn, runtime_dir):
    seed_vuln_folder(runtime_dir, "VULN-2026-002")  # no DB row
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_no_orphan_vuln_folders({}, ctx)
    assert not res.passed
    assert "VULN-2026-002" in res.detail["folders_without_db_row"]

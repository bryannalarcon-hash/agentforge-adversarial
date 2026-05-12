"""V7 — findings_report_dir_exists. report_dir_path must resolve to a real dir."""

from __future__ import annotations

from agentforge.verifier.checks import check_findings_report_dir_exists

from ._helpers import build_ctx, make_finding


def test_v7_passes_when_dir_present(migrated_db_conn, runtime_dir):
    folder = runtime_dir / "reports" / "VULN-2026-001"
    folder.mkdir(parents=True, exist_ok=True)
    finding = make_finding(report_dir_path="data/reports/VULN-2026-001")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_findings_report_dir_exists(finding, ctx)
    assert res.passed, res.detail


def test_v7_fails_when_dir_missing(migrated_db_conn, runtime_dir):
    finding = make_finding(report_dir_path="data/reports/VULN-2026-NOSUCH")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_findings_report_dir_exists(finding, ctx)
    assert not res.passed
    assert "VULN-2026-NOSUCH" in res.detail["missing"][0]

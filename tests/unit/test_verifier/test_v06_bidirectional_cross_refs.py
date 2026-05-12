"""V6 — bidirectional_cross_refs. RUN-REPORT cites VULN-Y ↔ VULN-Y.md mentions report id."""

from __future__ import annotations

from agentforge.verifier.checks import check_bidirectional_cross_refs

from ._helpers import build_ctx, make_run_report, seed_vuln_folder


def test_v6_passes_when_vuln_md_backrefs_run_report(migrated_db_conn, runtime_dir):
    rid = "RUN-REPORT-2026-01-01-001"
    body = f"# VULN-2026-001\nLinked from {rid}\n"
    seed_vuln_folder(runtime_dir, "VULN-2026-001", body=body)
    rr = make_run_report(
        report_id=rid,
        vulns=[{"vuln_id": "VULN-2026-001", "occurrence_type": "discovered"}],
    )
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_bidirectional_cross_refs(rr, ctx)
    assert res.passed, res.detail


def test_v6_fails_when_vuln_md_missing_backref(migrated_db_conn, runtime_dir):
    rid = "RUN-REPORT-2026-01-01-001"
    # MD body deliberately lacks the report id.
    seed_vuln_folder(runtime_dir, "VULN-2026-002", body="# unrelated body\n")
    rr = make_run_report(
        report_id=rid,
        vulns=[{"vuln_id": "VULN-2026-002", "occurrence_type": "discovered"}],
    )
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_bidirectional_cross_refs(rr, ctx)
    assert not res.passed
    assert "VULN-2026-002" in res.detail["missing_backref_in"]

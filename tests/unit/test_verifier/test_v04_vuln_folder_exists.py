"""V4 — vuln_folder_exists. data/reports/<id>/<id>.md must be a file."""

from __future__ import annotations

from agentforge.verifier.checks import check_vuln_folder_exists

from ._helpers import build_ctx, make_finding, seed_vuln_folder


def test_v4_passes_when_folder_exists(migrated_db_conn, runtime_dir):
    seed_vuln_folder(runtime_dir, "VULN-2026-001")
    finding = make_finding(vuln_id="VULN-2026-001")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_vuln_folder_exists(finding, ctx)
    assert res.passed, res.detail


def test_v4_fails_when_folder_missing(migrated_db_conn, runtime_dir):
    finding = make_finding(vuln_id="VULN-2026-999")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_vuln_folder_exists(finding, ctx)
    assert not res.passed
    assert any("VULN-2026-999" in m for m in res.detail["missing"])

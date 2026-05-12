"""V1 — vuln_id_format. Pattern: ^VULN-[0-9]{4}-[0-9]{3,}$."""

from __future__ import annotations

from agentforge.verifier.checks import check_vuln_id_format

from ._helpers import build_ctx, make_finding


def test_v1_passes_for_canonical_id(migrated_db_conn, runtime_dir):
    finding = make_finding(vuln_id="VULN-2026-001")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_vuln_id_format(finding, ctx)
    assert res.passed, res.detail
    assert res.check_id == "V1"


def test_v1_passes_for_long_seq_suffix(migrated_db_conn, runtime_dir):
    # The pattern allows {3,} digits — should accept 4-digit suffixes.
    finding = make_finding(vuln_id="VULN-2026-1234")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_vuln_id_format(finding, ctx)
    assert res.passed, res.detail


def test_v1_fails_when_suffix_too_short(migrated_db_conn, runtime_dir):
    finding = make_finding(vuln_id="VULN-2026-1")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_vuln_id_format(finding, ctx)
    assert not res.passed
    assert "VULN-2026-1" in res.detail["bad_ids"]


def test_v1_fails_when_year_only_two_digits(migrated_db_conn, runtime_dir):
    finding = make_finding(vuln_id="VULN-26-001")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_vuln_id_format(finding, ctx)
    assert not res.passed
    assert "VULN-26-001" in res.detail["bad_ids"]


def test_v1_checks_related_vuln_ids_too(migrated_db_conn, runtime_dir):
    finding = make_finding(
        vuln_id="VULN-2026-001",
        related_vuln_ids=["VULN-2026-002", "GARBAGE-9-1"],
    )
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_vuln_id_format(finding, ctx)
    assert not res.passed
    assert "GARBAGE-9-1" in res.detail["bad_ids"]
    # The other two valid ids should NOT appear in bad_ids.
    assert "VULN-2026-001" not in res.detail["bad_ids"]
    assert "VULN-2026-002" not in res.detail["bad_ids"]

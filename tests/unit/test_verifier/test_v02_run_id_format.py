"""V2 — run_id_format. Pattern: ^RUN-[0-9]{8}-[0-9]{4}$."""

from __future__ import annotations

from agentforge.verifier.checks import check_run_id_format

from ._helpers import build_ctx, make_run_report


def test_v2_passes_for_canonical_run_id(migrated_db_conn, runtime_dir):
    rr = make_run_report(run_id="RUN-20260512-0042")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_run_id_format(rr, ctx)
    assert res.passed, res.detail


def test_v2_fails_for_short_date(migrated_db_conn, runtime_dir):
    rr = make_run_report(run_id="RUN-2026-0042")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_run_id_format(rr, ctx)
    assert not res.passed
    assert "RUN-2026-0042" in res.detail["bad_ids"]


def test_v2_fails_for_short_seq(migrated_db_conn, runtime_dir):
    rr = make_run_report(run_id="RUN-20260512-12")
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_run_id_format(rr, ctx)
    assert not res.passed


def test_v2_passes_when_no_run_id_field(migrated_db_conn, runtime_dir):
    # Edge: empty target — V2 passes (no IDs to check).
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_run_id_format({}, ctx)
    assert res.passed

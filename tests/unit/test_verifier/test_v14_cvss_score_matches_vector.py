"""V14 — cvss_score_matches_vector. Recomputed CVSS4 base ≈ claimed score."""

from __future__ import annotations

from agentforge.verifier.checks import check_cvss_score_matches_vector

from ._helpers import CVSS_HIGH_SCORE, CVSS_HIGH_VECTOR, build_ctx, make_finding


def test_v14_passes_for_consistent_score(migrated_db_conn, runtime_dir):
    finding = make_finding(cvss={"vector": CVSS_HIGH_VECTOR, "score": CVSS_HIGH_SCORE})
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_cvss_score_matches_vector(finding, ctx)
    assert res.passed, res.detail


def test_v14_fails_when_score_off_by_half(migrated_db_conn, runtime_dir):
    finding = make_finding(
        cvss={"vector": CVSS_HIGH_VECTOR, "score": CVSS_HIGH_SCORE + 0.5},
    )
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_cvss_score_matches_vector(finding, ctx)
    assert not res.passed
    assert res.detail["delta"] > ctx.cvss_score_tolerance


def test_v14_end_of_run_walks_findings_table(migrated_db_conn, runtime_dir):
    # No findings rows → end-of-run mode passes with note.
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_cvss_score_matches_vector(None, ctx)
    assert res.passed
    assert "no findings" in res.detail["note"]

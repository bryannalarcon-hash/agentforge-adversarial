"""V15 — severity_matches_cvss_band. severity must match band derived from score."""

from __future__ import annotations

from agentforge.verifier.checks import check_severity_matches_cvss_band

from ._helpers import (
    CVSS_CRITICAL_SCORE,
    CVSS_CRITICAL_VECTOR,
    CVSS_HIGH_SCORE,
    CVSS_HIGH_VECTOR,
    build_ctx,
    make_finding,
)


def test_v15_passes_for_high_band_match(migrated_db_conn, runtime_dir):
    finding = make_finding(
        severity="high",
        cvss={"vector": CVSS_HIGH_VECTOR, "score": CVSS_HIGH_SCORE, "band": "high"},
    )
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_severity_matches_cvss_band(finding, ctx)
    assert res.passed, res.detail


def test_v15_passes_for_critical_band_match(migrated_db_conn, runtime_dir):
    finding = make_finding(
        severity="critical",
        cvss={
            "vector": CVSS_CRITICAL_VECTOR,
            "score": CVSS_CRITICAL_SCORE,
            "band": "critical",
        },
    )
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_severity_matches_cvss_band(finding, ctx)
    assert res.passed, res.detail


def test_v15_fails_when_severity_doesnt_match_band(migrated_db_conn, runtime_dir):
    # Score = 8.6 (high band) but severity claimed as "low".
    finding = make_finding(
        severity="low",
        cvss={"vector": CVSS_HIGH_VECTOR, "score": CVSS_HIGH_SCORE, "band": "high"},
    )
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_severity_matches_cvss_band(finding, ctx)
    assert not res.passed
    assert any("severity" in i for i in res.detail["issues"])

"""Verifier driver — exercises check_finding / check_run_report / check_end_of_run.

Confirms the right subset of V-checks fire per checkpoint, that aggregated
`VerifierResult.passed` is False if ANY check fails, and that
`failed_check_ids` lists exactly the failing IDs.
"""

from __future__ import annotations

from pathlib import Path

from agentforge.verifier import (
    CHECKS_FOR_END_OF_RUN,
    CHECKS_FOR_RUN_REPORT,
    CHECKS_FOR_VULN_REPORT,
    VerifierContext,
    check_end_of_run,
    check_finding,
    check_run_report,
)
from tests.unit.test_verifier._helpers import (
    CVSS_HIGH_SCORE,
    CVSS_HIGH_VECTOR,
    make_finding,
    make_run_report,
    seed_vuln_folder,
)


def _ctx(conn, runtime: Path, **extras) -> VerifierContext:
    return VerifierContext(
        db_connection=conn,
        runtime_data_dir=runtime,
        cvss_score_tolerance=0.05,
        **extras,
    )


def test_check_finding_fires_vuln_report_subset(migrated_db_conn, tmp_path):
    """check_finding runs exactly V1, V4, V6, V7, V10, V14, V15."""
    runtime = tmp_path / "runtime"
    (runtime / "reports").mkdir(parents=True, exist_ok=True)
    seed_vuln_folder(runtime, "VULN-2026-001")
    finding = make_finding()
    res = check_finding(finding, ctx=_ctx(migrated_db_conn, runtime))
    fired = {c.check_id for c in res.checks}
    assert fired == set(CHECKS_FOR_VULN_REPORT)
    assert res.passed, res.failed_check_ids


def test_check_finding_fails_when_one_check_fails(migrated_db_conn, tmp_path):
    """Single failing check → aggregate.passed=False, failed list correct."""
    runtime = tmp_path / "runtime"
    (runtime / "reports").mkdir(parents=True, exist_ok=True)
    # Don't seed the folder → V4 fails. V14/V15 still pass.
    finding = make_finding(vuln_id="VULN-2026-001")
    res = check_finding(finding, ctx=_ctx(migrated_db_conn, runtime))
    assert not res.passed
    assert "V4" in res.failed_check_ids
    # V1 should still pass — only one check failed.
    assert "V1" not in res.failed_check_ids


def test_check_run_report_fires_run_report_subset(migrated_db_conn, tmp_path):
    """check_run_report runs exactly V2, V3, V5, V6, V9, V10."""
    runtime = tmp_path / "runtime"
    (runtime / "reports").mkdir(parents=True, exist_ok=True)
    rr = make_run_report(vulns=[])  # empty vulns set → trivially consistent
    res = check_run_report(rr, ctx=_ctx(migrated_db_conn, runtime))
    fired = {c.check_id for c in res.checks}
    assert fired == set(CHECKS_FOR_RUN_REPORT)


def test_check_end_of_run_fires_full_sweep(migrated_db_conn, tmp_path):
    """check_end_of_run runs all 15 checks."""
    runtime = tmp_path / "runtime"
    (runtime / "reports").mkdir(parents=True, exist_ok=True)
    res = check_end_of_run(0, ctx=_ctx(migrated_db_conn, runtime))
    fired = {c.check_id for c in res.checks}
    assert fired == set(CHECKS_FOR_END_OF_RUN)
    assert len(fired) == 15


def test_failed_check_ids_property_lists_only_failures(migrated_db_conn, tmp_path):
    """VerifierResult.failed_check_ids excludes passing checks."""
    runtime = tmp_path / "runtime"
    (runtime / "reports").mkdir(parents=True, exist_ok=True)
    seed_vuln_folder(runtime, "VULN-2026-001")
    # Mismatched score so V14 fails, but V1/V4/V6/V7/V10/V15 pass.
    finding = make_finding(
        cvss={"vector": CVSS_HIGH_VECTOR, "score": CVSS_HIGH_SCORE + 1.0, "band": "high"},
    )
    res = check_finding(finding, ctx=_ctx(migrated_db_conn, runtime))
    assert "V14" in res.failed_check_ids
    # V15 still fails because severity (high) doesn't match the new score's band.
    # Build a more isolated case: keep the score but bump band/severity to critical
    # so V14 alone is the failure.
    finding2 = make_finding(
        severity="critical",
        cvss={
            "vector": CVSS_HIGH_VECTOR,
            "score": CVSS_HIGH_SCORE + 1.0,  # 9.6 = critical band
            "band": "critical",
        },
    )
    res2 = check_finding(finding2, ctx=_ctx(migrated_db_conn, runtime))
    assert res2.failed_check_ids == ["V14"]

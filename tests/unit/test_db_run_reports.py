"""Unit tests for RunReportsRepository."""

from __future__ import annotations


def _setup_run_pk(repos) -> int:
    uid = repos.users.create(email="rr@example.com").user.id
    cid = repos.conversations.create(user_id=uid).id
    tv = repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    return repos.runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id


def test_create_minimal(repos):
    rid = _setup_run_pk(repos)
    rr = repos.run_reports.create(
        report_id="RUN-REPORT-2026-01-01-001",
        run_id=rid,
        run_status="complete",
        md_path="data/reports/x.md",
        json_path="data/reports/x.json",
    )
    assert rr.report_id == "RUN-REPORT-2026-01-01-001"
    assert rr.run_status == "complete"
    assert rr.total_cost_usd == 0.0
    assert rr.coverage_delta_json is None
    assert rr.verifier_summary_json is None


def test_create_with_optionals_serializes_json(repos):
    rid = _setup_run_pk(repos)
    rr = repos.run_reports.create(
        report_id="RUN-REPORT-2026-01-01-001",
        run_id=rid,
        run_status="complete",
        md_path="m.md",
        json_path="j.json",
        total_cost_usd=1.5,
        halt_reason=None,
        coverage_delta={"prompt-injection": 0.4},
        verifier_summary={"V1": "pass"},
    )
    assert rr.total_cost_usd == 1.5
    assert "prompt-injection" in rr.coverage_delta_json
    assert "V1" in rr.verifier_summary_json


def test_create_with_vuln_occurrences_persists_join_rows(repos):
    rid = _setup_run_pk(repos)
    rr = repos.run_reports.create(
        report_id="RUN-REPORT-2026-01-01-002",
        run_id=rid,
        run_status="complete",
        md_path="a.md",
        json_path="a.json",
        vuln_occurrences=[
            ("VULN-2026-001", "discovered"),
            ("VULN-2026-002", "regression-detected"),
        ],
    )
    listed = repos.run_reports.list_vulns(rr.id)
    assert sorted(listed) == [
        ("VULN-2026-001", "discovered"),
        ("VULN-2026-002", "regression-detected"),
    ]


def test_get_returns_row(repos):
    rid = _setup_run_pk(repos)
    repos.run_reports.create(
        report_id="RUN-REPORT-2026-01-01-001",
        run_id=rid, run_status="halted", md_path="m", json_path="j",
        halt_reason="user-stop",
    )
    row = repos.run_reports.get("RUN-REPORT-2026-01-01-001")
    assert row is not None
    assert row.run_status == "halted"
    assert row.halt_reason == "user-stop"


def test_get_unknown_returns_none(repos):
    assert repos.run_reports.get("RUN-REPORT-9999-99-99-999") is None


def test_list_for_run(repos):
    rid = _setup_run_pk(repos)
    repos.run_reports.create(
        report_id="RUN-REPORT-2026-01-01-001",
        run_id=rid, run_status="complete", md_path="m", json_path="j",
    )
    repos.run_reports.create(
        report_id="RUN-REPORT-2026-01-01-002",
        run_id=rid, run_status="complete", md_path="m", json_path="j",
    )
    rows = repos.run_reports.list_for_run(rid)
    assert len(rows) == 2


def test_list_vulns_empty_when_none(repos):
    rid = _setup_run_pk(repos)
    rr = repos.run_reports.create(
        report_id="RUN-REPORT-2026-01-01-001",
        run_id=rid, run_status="complete", md_path="m", json_path="j",
    )
    assert repos.run_reports.list_vulns(rr.id) == []

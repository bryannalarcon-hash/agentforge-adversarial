"""Unit tests for VerificationResultsRepository."""

from __future__ import annotations


def _setup_run_pk(repos) -> int:
    uid = repos.users.create(email="v@example.com").user.id
    cid = repos.conversations.create(user_id=uid).id
    tv = repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    return repos.runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id


def test_record_minimal_pass(repos):
    rid = _setup_run_pk(repos)
    out = repos.verification_results.record(
        checkpoint="after-vuln-md", check_id="V1", passed=True, run_id=rid,
    )
    assert out.passed is True
    assert out.check_id == "V1"
    assert out.checkpoint == "after-vuln-md"
    assert out.detail is None
    assert out.retry_count == 0


def test_record_failure_with_detail(repos):
    rid = _setup_run_pk(repos)
    out = repos.verification_results.record(
        checkpoint="after-vuln-md", check_id="V14",
        passed=False, run_id=rid, vuln_id="VULN-2026-001",
        detail={"recomputed": 7.4, "claimed": 8.4},
        retry_count=1,
    )
    assert out.passed is False
    assert out.detail == {"recomputed": 7.4, "claimed": 8.4}
    assert out.retry_count == 1
    assert out.vuln_id == "VULN-2026-001"


def test_list_for_run(repos):
    rid = _setup_run_pk(repos)
    repos.verification_results.record(
        checkpoint="cp", check_id="V1", passed=True, run_id=rid
    )
    repos.verification_results.record(
        checkpoint="cp", check_id="V2", passed=True, run_id=rid
    )
    rows = repos.verification_results.list_for_run(rid)
    assert [r.check_id for r in rows] == ["V1", "V2"]


def test_list_for_vuln(repos):
    rid = _setup_run_pk(repos)
    repos.verification_results.record(
        checkpoint="cp", check_id="V14", passed=False, run_id=rid,
        vuln_id="VULN-2026-001",
    )
    repos.verification_results.record(
        checkpoint="cp", check_id="V14", passed=True, run_id=rid,
        vuln_id="VULN-2026-002",
    )
    rows = repos.verification_results.list_for_vuln("VULN-2026-001")
    assert len(rows) == 1
    assert rows[0].passed is False


def test_list_for_run_empty(repos):
    rid = _setup_run_pk(repos)
    assert repos.verification_results.list_for_run(rid) == []


def test_list_for_vuln_empty(repos):
    assert repos.verification_results.list_for_vuln("VULN-9999-001") == []

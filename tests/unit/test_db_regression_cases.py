"""Unit tests for RegressionRepository."""

from __future__ import annotations

import pytest


def _seed_finding(repos, vuln_id: str = "VULN-2026-001"):
    """Insert a minimal findings row directly so the FK on regression_cases.vuln_id resolves.

    Going through FindingsRepository.create() requires more orchestration
    than this unit needs; the regression repo only cares that vuln_id exists.

    Idempotent for setup: re-uses the user/conversation/target/run if they
    already exist so multiple findings can share infra in one test.
    """
    if repos.users.get_by_email("reg@example.com") is None:
        repos.users.create(email="reg@example.com")
    uid = repos.users.get_by_email("reg@example.com").id

    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id

    if repos.target_versions.get_active("http://t.local") is None:
        repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    tv = repos.target_versions.get_active("http://t.local")

    if repos.runs.get("RUN-20260101-0001") is None:
        repos.runs.create(
            run_id="RUN-20260101-0001",
            conversation_id=cid,
            target_version_id=tv.id,
        )
    run_pk = repos.runs.get("RUN-20260101-0001").id

    repos.conn.execute(
        """
        INSERT INTO findings
            (vuln_id, run_id, category, severity, cvss_vector, cvss_score,
             cvss_band, cvss_rationale_json, judge_verdict_json, payload_json,
             report_dir_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (vuln_id, run_pk, "prompt-injection", "high",
         "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
         8.4, "high", "{}", "{}", "{}", ""),
    )


def test_freeze_returns_row_with_defaults(repos):
    _seed_finding(repos)
    row = repos.regression.freeze(
        vuln_id="VULN-2026-001",
        target_version="copilot:1.0",
        frozen_yaml_path="data/reports/VULN-2026-001/tests/case.yaml",
    )
    assert row.regression_eligible is True
    assert row.last_run_verdict is None
    assert row.last_run_at is None


def test_freeze_with_eligible_false(repos):
    _seed_finding(repos)
    row = repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:1", frozen_yaml_path="x.yaml",
        regression_eligible=False,
    )
    assert row.regression_eligible is False


def test_freeze_duplicate_path_raises(repos):
    _seed_finding(repos)
    repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:1",
        frozen_yaml_path="dup.yaml",
    )
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.regression.freeze(
            vuln_id="VULN-2026-001", target_version="t:1",
            frozen_yaml_path="dup.yaml",
        )


def test_record_replay_updates_verdict_and_at(repos):
    _seed_finding(repos)
    row = repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:1",
        frozen_yaml_path="x.yaml",
    )
    out = repos.regression.record_replay(row.id, "fix-holds")
    assert out.last_run_verdict == "fix-holds"
    assert out.last_run_at is not None


def test_record_replay_regression_detected(repos):
    _seed_finding(repos)
    row = repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:1",
        frozen_yaml_path="x.yaml",
    )
    out = repos.regression.record_replay(row.id, "regression-detected")
    assert out.last_run_verdict == "regression-detected"


def test_list_eligible_excludes_quarantined(repos):
    _seed_finding(repos, vuln_id="VULN-2026-001")
    _seed_finding(repos, vuln_id="VULN-2026-002")
    a = repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:1", frozen_yaml_path="a.yaml",
    )
    b = repos.regression.freeze(
        vuln_id="VULN-2026-002", target_version="t:1", frozen_yaml_path="b.yaml",
    )
    repos.regression.quarantine(b.id)
    rows = repos.regression.list_eligible()
    assert [r.id for r in rows] == [a.id]


def test_list_for_vuln(repos):
    _seed_finding(repos)
    repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:1", frozen_yaml_path="a.yaml",
    )
    repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:2", frozen_yaml_path="b.yaml",
    )
    rows = repos.regression.list_for_vuln("VULN-2026-001")
    assert len(rows) == 2


def test_list_for_vuln_empty(repos):
    assert repos.regression.list_for_vuln("VULN-9999-001") == []


def test_quarantine_marks_ineligible(repos):
    _seed_finding(repos)
    row = repos.regression.freeze(
        vuln_id="VULN-2026-001", target_version="t:1", frozen_yaml_path="a.yaml",
    )
    repos.regression.quarantine(row.id)
    rows = repos.regression.list_for_vuln("VULN-2026-001")
    assert rows[0].regression_eligible is False

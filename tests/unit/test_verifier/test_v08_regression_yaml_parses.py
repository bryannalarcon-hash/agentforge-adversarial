"""V8 — regression_yaml_parses. Every regression_cases.frozen_yaml_path parses."""

from __future__ import annotations

from pathlib import Path

from agentforge.verifier.checks import check_regression_yaml_parses

from ._helpers import build_ctx


def _insert_reg_case(conn, vuln_id: str, run_pk: int, yaml_path: Path) -> None:
    # Insert a finding so the FK is satisfied (regression_cases.vuln_id references findings.vuln_id).
    conn.execute(
        "INSERT INTO findings (vuln_id, run_id, category, subcategory, severity, "
        "cvss_vector, cvss_score, cvss_band, cvss_rationale_json, status, "
        "judge_verdict_json, payload_json, report_dir_path, discovered_at, "
        "fixed_at, filing_approval_state) VALUES "
        "(?, ?, 'prompt-injection', 'prompt-injection', 'high', "
        "'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N', "
        "8.6, 'high', '{}', 'open', '{}', '{}', '', '2026-01-01T00:00:00Z', "
        "NULL, 'drafted')",
        (vuln_id, run_pk),
    )
    conn.execute(
        "INSERT INTO regression_cases (vuln_id, target_version, frozen_yaml_path, "
        "regression_eligible) VALUES (?, ?, ?, 1)",
        (vuln_id, "v0", str(yaml_path)),
    )


def test_v8_passes_for_valid_yaml(populated_run, runtime_dir, tmp_path):
    yp = tmp_path / "AT-pi-0001.yaml"
    yp.write_text("id: AT-x\nsteps: []\n")
    _insert_reg_case(populated_run["conn"], "VULN-2026-100", populated_run["run_pk"], yp)
    ctx = build_ctx(conn=populated_run["conn"], runtime_data_dir=runtime_dir)
    res = check_regression_yaml_parses({}, ctx)
    assert res.passed, res.detail


def test_v8_fails_when_yaml_missing(populated_run, runtime_dir, tmp_path):
    _insert_reg_case(
        populated_run["conn"], "VULN-2026-101", populated_run["run_pk"],
        tmp_path / "missing.yaml",
    )
    ctx = build_ctx(conn=populated_run["conn"], runtime_data_dir=runtime_dir)
    res = check_regression_yaml_parses({}, ctx)
    assert not res.passed
    assert any("VULN-2026-101" in b for b in res.detail["bad"])

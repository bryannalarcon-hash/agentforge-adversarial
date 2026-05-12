"""V13 — no_orphan_eval_cases. AT-*.yaml files must be referenced by regression_cases."""

from __future__ import annotations

from agentforge.verifier.checks import check_no_orphan_eval_cases

from ._helpers import build_ctx, seed_vuln_folder


def _add_at_yaml(runtime_dir, vuln_id: str, name: str = "AT-pi-0001.yaml"):
    folder = seed_vuln_folder(runtime_dir, vuln_id)
    tests = folder / "tests"
    tests.mkdir(parents=True, exist_ok=True)
    p = tests / name
    p.write_text("id: AT-x\nsteps: []\n")
    return p


def _insert_reg(conn, vuln_id: str, run_pk: int, yaml_path) -> None:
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
        (vuln_id, "v0", str(yaml_path.resolve())),
    )


def test_v13_passes_when_every_yaml_referenced(populated_run, runtime_dir):
    yp = _add_at_yaml(runtime_dir, "VULN-2026-001")
    _insert_reg(populated_run["conn"], "VULN-2026-001", populated_run["run_pk"], yp)
    ctx = build_ctx(conn=populated_run["conn"], runtime_data_dir=runtime_dir)
    res = check_no_orphan_eval_cases({}, ctx)
    assert res.passed, res.detail


def test_v13_fails_for_orphan_yaml(migrated_db_conn, runtime_dir):
    _add_at_yaml(runtime_dir, "VULN-2026-002")  # no regression_cases row
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_no_orphan_eval_cases({}, ctx)
    assert not res.passed
    assert any("VULN-2026-002" in o for o in res.detail["orphans"])

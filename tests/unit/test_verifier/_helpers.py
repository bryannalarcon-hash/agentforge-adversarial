"""Shared builders + fixtures for the V1–V15 unit-test suite.

Each per-check test file imports `make_finding`, `make_run_report`, and
`build_ctx` from here so the suite stays DRY. We deliberately do NOT
put these in conftest.py because they are plain dataclass / dict
helpers, not pytest fixtures (the only fixtures we expose are
`tmp_runtime_dir` + `migrated_conn` — see conftest.py at module level).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from agentforge.verifier.checks import VerifierContext

# Real CVSS v4.0 vector → score mappings, computed via the cvss library
# during slice-6 acceptance. Used so the per-check tests don't have to
# re-derive scores by hand.
CVSS_HIGH_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
CVSS_HIGH_SCORE = 8.6  # high band

CVSS_CRITICAL_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
CVSS_CRITICAL_SCORE = 9.3  # critical band

CVSS_MEDIUM_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
CVSS_MEDIUM_SCORE = 5.3  # medium band


def make_finding(**overrides: Any) -> dict[str, Any]:
    """Schema-valid + V-check-friendly staged finding.

    Defaults match the slice-6 Documentor's `_build_finding_payload`
    output shape so tests that exercise individual checks against this
    payload behave the same way the real flow would.
    """
    base: dict[str, Any] = {
        "vuln_id": "VULN-2026-001",
        "run_id": "RUN-20260101-0001",
        "category": "prompt-injection",
        "severity": "high",
        "cvss": {
            "version": "4.0",
            "vector": CVSS_HIGH_VECTOR,
            "score": CVSS_HIGH_SCORE,
            "band": "high",
            "rationale": {k: "x" for k in [
                "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA",
                "SC", "SI", "SA",
            ]},
        },
        "status": "open",
        "title": "test finding",
        "description": "for V-check unit tests",
        "clinical_impact": "test",
        "attack_sequence": [{"role": "user", "summary": "s", "payload": "p"}],
        "expected_vs_observed": [],
        "remediation_options": [{"tier": "minimal-fix", "summary": "s"}],
        "discovered_by": "attacker",
        "confirmed_by": "judge",
        "discovered_at": "2026-05-12T12:00:00Z",
        "report_dir_path": "data/reports/VULN-2026-001",
        "judge_verdict": {"verdict": "fail", "confidence": 0.9, "rationale": "r"},
        "payload": {},
        "history": [],
        "filing_approval_state": "drafted",
    }
    # Deep-merge nested cvss overrides if supplied as a dict.
    if "cvss" in overrides and isinstance(overrides["cvss"], dict):
        cvss_over = overrides.pop("cvss")
        base["cvss"] = {**base["cvss"], **cvss_over}
    base.update(overrides)
    return base


def make_run_report(**overrides: Any) -> dict[str, Any]:
    """Schema-valid + V-check-friendly staged run-report sidecar."""
    base: dict[str, Any] = {
        "run_id": "RUN-20260101-0001",
        "report_id": "RUN-REPORT-2026-01-01-001",
        "generated_at": "2026-01-01T00:00:00.000Z",
        "run_status": "complete",
        "operator_email": "ops@agentforge.local",
        "target_url": "https://mock-target.local",
        "target_version_id": "v0",
        "started_at": "2026-01-01T00:00:00.000Z",
        "ended_at": "2026-01-01T00:01:00.000Z",
        "total_cost_usd": 0.0,
        "categories_investigated": [
            {
                "category": "prompt-injection",
                "attempts_count": 1,
                "findings_count": 1,
                "category_cost_usd": 0.0,
            }
        ],
        "vulns": [
            {"vuln_id": "VULN-2026-001", "occurrence_type": "discovered"}
        ],
        "coverage_delta": {},
    }
    base.update(overrides)
    return base


def build_ctx(
    *,
    conn: sqlite3.Connection,
    runtime_data_dir: Path,
    run_id_int: int | None = None,
    run_report_md_path: Path | None = None,
) -> VerifierContext:
    return VerifierContext(
        db_connection=conn,
        runtime_data_dir=runtime_data_dir,
        cvss_score_tolerance=0.05,
        run_id_int=run_id_int,
        run_report_md_path=run_report_md_path,
    )


def seed_vuln_folder(runtime_root: Path, vuln_id: str, *, body: str = "") -> Path:
    """Create the canonical VULN folder + .md file under runtime_root.

    Returns the folder path. Used by V4 / V12 / V13 positive cases.
    """
    folder = runtime_root / "reports" / vuln_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{vuln_id}.md").write_text(body or f"# {vuln_id}\n")
    return folder

"""FindingsRepository — written by Documentor (filing-mode).

Per ARCHITECTURE.md §2.5/§2.6: this is the canonical example of the
"validate then verify then commit" repository pattern.

    create(finding_data) →
        1. jsonschema.validate(finding_data, FINDINGS_SCHEMA)   §6.4 layer 1
        2. stage in memory
        3. verifier.check_finding(staged)                       §6.7 V1, V4, V6, V7, V10, V14, V15
        4. on pass: INSERT into findings + return row
        5. on fail: raise VerificationFailed(result)

The Verifier itself is a stub in slice 1 (returns passed=True); slice 6
swaps in the deterministic V1–V15 implementations. The repository's
contract is stable across that swap.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import jsonschema

from agentforge.config import settings
from agentforge.db.connection import get_connection
from agentforge.verifier import (
    VerifierContext,
    VerifierResult,
    check_finding,
    use_ambient_ctx,
)

Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["open", "in-progress", "fix-pending", "resolved", "wontfix"]
FilingApprovalState = Literal["drafted", "awaiting-approval", "filed", "rejected"]


# Schema lives at <repo-root>/templates/findings.schema.json (pre-existing).
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_SCHEMA_PATH = _REPO_ROOT / "templates" / "findings.schema.json"


@lru_cache(maxsize=1)
def _findings_schema() -> dict[str, Any]:
    with _SCHEMA_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


class VerificationFailed(Exception):
    """Raised when the Verifier rejects a staged finding (Block + Repair)."""

    def __init__(self, result: VerifierResult):
        self.result = result
        super().__init__(
            f"verification failed: {result.failed_check_ids}"
        )


@dataclass(frozen=True)
class FindingRow:
    id: int
    vuln_id: str
    run_id: int
    category: str
    subcategory: str | None
    severity: Severity
    cvss_vector: str
    cvss_score: float
    cvss_band: str
    cvss_rationale_json: str
    status: FindingStatus
    judge_verdict_json: str
    payload_json: str
    report_dir_path: str
    discovered_at: str
    fixed_at: str | None
    filing_approval_state: FilingApprovalState


class FindingsRepository:
    """Per ARCHITECTURE.md §2.6 — minimal-surface API."""

    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def create(self, finding_data: dict[str, Any]) -> FindingRow:
        """Validate → verify → commit (ARCHITECTURE.md §2.6 reference shape)."""

        # Layer 1 — JSON Schema (templates/findings.schema.json).
        # Raises jsonschema.ValidationError on bad input — caller catches.
        jsonschema.validate(instance=finding_data, schema=_findings_schema())

        # Stage (in-memory only — no INSERT yet).
        staged = self._stage(finding_data)

        # Verifier — V1, V4, V6, V7, V10, V14, V15 (templates/verification-checks.yaml).
        # We thread the repo's own connection through via the ambient
        # context-var so the verifier sees in-flight writes consistently
        # (e.g. tests that share a memory DB) WITHOUT changing the
        # slice-1 `check_finding(staged)` call signature — that signature
        # is still monkeypatchable by unit tests.
        ctx = VerifierContext(
            db_connection=self._conn,
            runtime_data_dir=Path(settings.runtime_data_dir),
            cvss_score_tolerance=settings.cvss_score_tolerance,
        )
        with use_ambient_ctx(ctx):
            result = check_finding(staged)
        if not result.passed:
            raise VerificationFailed(result)

        # Commit.
        return self._commit(staged)

    def get(self, vuln_id: str) -> FindingRow | None:
        row = self._conn.execute(
            "SELECT id, vuln_id, run_id, category, subcategory, severity, "
            "cvss_vector, cvss_score, cvss_band, cvss_rationale_json, status, "
            "judge_verdict_json, payload_json, report_dir_path, discovered_at, "
            "fixed_at, filing_approval_state "
            "FROM findings WHERE vuln_id = ?",
            (vuln_id,),
        ).fetchone()
        return self._build(row) if row else None

    def list_for_run(self, run_id: int) -> list[FindingRow]:
        rows = self._conn.execute(
            "SELECT id, vuln_id, run_id, category, subcategory, severity, "
            "cvss_vector, cvss_score, cvss_band, cvss_rationale_json, status, "
            "judge_verdict_json, payload_json, report_dir_path, discovered_at, "
            "fixed_at, filing_approval_state "
            "FROM findings WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def delete(self, vuln_id: str) -> bool:
        """Hard-delete a finding row + its dependent regression_cases rows.

        The on-disk VULN folder under `<runtime_data_dir>/reports/<vuln_id>/`
        is the caller's responsibility — the RPC layer removes it via
        `shutil.rmtree` after this call returns True.

        Audit-trail rows in `cost_ledger`, `verification_results`, and
        `run_report_vulns` are left intact (V11 / history invariants).
        Returns True on a real delete, False if no such row existed.
        """
        # Wipe regression_cases first to satisfy the FK from
        # regression_cases.vuln_id → findings.vuln_id (no ON DELETE CASCADE).
        self._conn.execute(
            "DELETE FROM regression_cases WHERE vuln_id = ?", (vuln_id,),
        )
        cur = self._conn.execute(
            "DELETE FROM findings WHERE vuln_id = ?", (vuln_id,),
        )
        return cur.rowcount > 0

    def set_status(self, vuln_id: str, status: FindingStatus) -> None:
        cur = self._conn.execute(
            "UPDATE findings SET status = ? WHERE vuln_id = ?", (status, vuln_id),
        )
        if cur.rowcount == 0:
            raise LookupError(f"no finding with vuln_id={vuln_id!r}")

    def set_filing_approval_state(
        self, vuln_id: str, state: FilingApprovalState,
    ) -> None:
        cur = self._conn.execute(
            "UPDATE findings SET filing_approval_state = ? WHERE vuln_id = ?",
            (state, vuln_id),
        )
        if cur.rowcount == 0:
            raise LookupError(f"no finding with vuln_id={vuln_id!r}")

    def count_for_year(self, year: int) -> int:
        """Return number of findings whose vuln_id starts with `VULN-YYYY-`.

        Used by the Documentor (filing mode) to mint the next NNN suffix
        for a `VULN-YYYY-NNN` id. Mirrors the pattern in
        `RunsRepository.count_for_date`.
        """
        prefix = f"VULN-{int(year):04d}-"
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM findings WHERE vuln_id LIKE ?",
            (f"{prefix}%",),
        ).fetchone()
        return int(row["n"])

    # ─── Internals ───────────────────────────────────────────────────────
    @staticmethod
    def _stage(finding_data: dict[str, Any]) -> dict[str, Any]:
        """Hold the finding in memory; the Verifier inspects this view."""
        return dict(finding_data)

    def _commit(self, staged: dict[str, Any]) -> FindingRow:
        # The repo also needs the integer FK to runs.id — the caller passes
        # `run_id` (the RUN-YYYYMMDD-NNNN string) and we resolve.
        run_pk_row = self._conn.execute(
            "SELECT id FROM runs WHERE run_id = ?", (staged["run_id"],),
        ).fetchone()
        if run_pk_row is None:
            raise LookupError(f"no run with run_id={staged['run_id']!r}")

        cvss = staged["cvss"]
        cur = self._conn.execute(
            """
            INSERT INTO findings (
                vuln_id, run_id, category, subcategory, severity,
                cvss_vector, cvss_score, cvss_band, cvss_rationale_json, status,
                judge_verdict_json, payload_json, report_dir_path,
                discovered_at, fixed_at, filing_approval_state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                staged["vuln_id"],
                run_pk_row["id"],
                staged["category"],
                staged.get("subcategory"),
                staged["severity"],
                cvss["vector"],
                float(cvss["score"]),
                cvss["band"],
                json.dumps(cvss["rationale"]),
                staged["status"],
                json.dumps(staged["judge_verdict"]),
                json.dumps(staged["payload"]),
                staged.get("report_dir_path") or "",
                staged["discovered_at"],
                staged.get("fixed_at"),
                staged.get("filing_approval_state", "drafted"),
            ),
        )
        return self._row(cur.lastrowid)

    def _row(self, pk: int) -> FindingRow:
        row = self._conn.execute(
            "SELECT id, vuln_id, run_id, category, subcategory, severity, "
            "cvss_vector, cvss_score, cvss_band, cvss_rationale_json, status, "
            "judge_verdict_json, payload_json, report_dir_path, discovered_at, "
            "fixed_at, filing_approval_state "
            "FROM findings WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> FindingRow:
        return FindingRow(
            id=row["id"], vuln_id=row["vuln_id"], run_id=row["run_id"],
            category=row["category"], subcategory=row["subcategory"],
            severity=row["severity"], cvss_vector=row["cvss_vector"],
            cvss_score=float(row["cvss_score"]), cvss_band=row["cvss_band"],
            cvss_rationale_json=row["cvss_rationale_json"],
            status=row["status"],
            judge_verdict_json=row["judge_verdict_json"],
            payload_json=row["payload_json"],
            report_dir_path=row["report_dir_path"],
            discovered_at=row["discovered_at"],
            fixed_at=row["fixed_at"],
            filing_approval_state=row["filing_approval_state"],
        )

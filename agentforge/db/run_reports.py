"""RunReportsRepository — written by Documentor (run-report mode).

Per ARCHITECTURE.md §2.5: validator is "schema + Verifier V5, V9".
Slice 6 wires the V5 (set equality) / V9 (cost SUM) checks; here we ship the
write surface and the join-table operations.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Literal

from agentforge.db.connection import get_connection

OccurrenceType = Literal[
    "discovered", "reopened", "replayed-clean", "regression-detected",
]


@dataclass(frozen=True)
class RunReportRow:
    id: int
    report_id: str
    run_id: int
    generated_at: str
    run_status: str
    halt_reason: str | None
    total_cost_usd: float
    md_path: str
    json_path: str
    coverage_delta_json: str | None
    verifier_summary_json: str | None


class RunReportsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def create(
        self,
        *,
        report_id: str,
        run_id: int,
        run_status: str,
        md_path: str,
        json_path: str,
        total_cost_usd: float = 0.0,
        halt_reason: str | None = None,
        coverage_delta: dict | None = None,
        verifier_summary: dict | None = None,
        vuln_occurrences: list[tuple[str, OccurrenceType]] | None = None,
    ) -> RunReportRow:
        cur = self._conn.execute(
            """
            INSERT INTO run_reports (
                report_id, run_id, run_status, halt_reason, total_cost_usd,
                md_path, json_path, coverage_delta_json, verifier_summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_id, run_id, run_status, halt_reason, total_cost_usd,
                md_path, json_path,
                json.dumps(coverage_delta) if coverage_delta else None,
                json.dumps(verifier_summary) if verifier_summary else None,
            ),
        )
        rr_id = cur.lastrowid

        for vuln_id, occurrence in (vuln_occurrences or []):
            self._conn.execute(
                "INSERT INTO run_report_vulns "
                "(run_report_id, vuln_id, occurrence_type) VALUES (?, ?, ?)",
                (rr_id, vuln_id, occurrence),
            )

        return self._row(rr_id)

    def list_vulns(self, run_report_id: int) -> list[tuple[str, OccurrenceType]]:
        rows = self._conn.execute(
            "SELECT vuln_id, occurrence_type FROM run_report_vulns "
            "WHERE run_report_id = ? ORDER BY vuln_id",
            (run_report_id,),
        ).fetchall()
        return [(r["vuln_id"], r["occurrence_type"]) for r in rows]

    def get(self, report_id: str) -> RunReportRow | None:
        row = self._conn.execute(
            "SELECT id, report_id, run_id, generated_at, run_status, halt_reason, "
            "total_cost_usd, md_path, json_path, coverage_delta_json, "
            "verifier_summary_json FROM run_reports WHERE report_id = ?",
            (report_id,),
        ).fetchone()
        return self._build(row) if row else None

    def list_for_run(self, run_id: int) -> list[RunReportRow]:
        rows = self._conn.execute(
            "SELECT id, report_id, run_id, generated_at, run_status, halt_reason, "
            "total_cost_usd, md_path, json_path, coverage_delta_json, "
            "verifier_summary_json FROM run_reports WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def _row(self, pk: int) -> RunReportRow:
        row = self._conn.execute(
            "SELECT id, report_id, run_id, generated_at, run_status, halt_reason, "
            "total_cost_usd, md_path, json_path, coverage_delta_json, "
            "verifier_summary_json FROM run_reports WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> RunReportRow:
        return RunReportRow(
            id=row["id"], report_id=row["report_id"], run_id=row["run_id"],
            generated_at=row["generated_at"], run_status=row["run_status"],
            halt_reason=row["halt_reason"],
            total_cost_usd=float(row["total_cost_usd"]),
            md_path=row["md_path"], json_path=row["json_path"],
            coverage_delta_json=row["coverage_delta_json"],
            verifier_summary_json=row["verifier_summary_json"],
        )

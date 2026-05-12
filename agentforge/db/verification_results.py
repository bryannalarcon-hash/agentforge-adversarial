"""VerificationResultsRepository — written by the Verifier itself.

Per ARCHITECTURE.md §2.5: no external validator (this is internal audit log
of the V1–V15 checks). One row per check per checkpoint per retry.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from agentforge.db.connection import get_connection


@dataclass(frozen=True)
class VerificationResultRow:
    id: int
    checkpoint: str
    run_id: int | None
    vuln_id: str | None
    check_id: str
    passed: bool
    detail: dict[str, Any] | None
    retry_count: int
    ran_at: str


class VerificationResultsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def record(
        self,
        *,
        checkpoint: str,
        check_id: str,
        passed: bool,
        run_id: int | None = None,
        vuln_id: str | None = None,
        detail: dict[str, Any] | None = None,
        retry_count: int = 0,
    ) -> VerificationResultRow:
        cur = self._conn.execute(
            "INSERT INTO verification_results "
            "(checkpoint, run_id, vuln_id, check_id, passed, detail_json, retry_count) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                checkpoint, run_id, vuln_id, check_id,
                1 if passed else 0,
                json.dumps(detail) if detail is not None else None,
                retry_count,
            ),
        )
        return self._row(cur.lastrowid)

    def list_for_run(self, run_id: int) -> list[VerificationResultRow]:
        rows = self._conn.execute(
            "SELECT id, checkpoint, run_id, vuln_id, check_id, passed, "
            "detail_json, retry_count, ran_at "
            "FROM verification_results WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def list_for_vuln(self, vuln_id: str) -> list[VerificationResultRow]:
        rows = self._conn.execute(
            "SELECT id, checkpoint, run_id, vuln_id, check_id, passed, "
            "detail_json, retry_count, ran_at "
            "FROM verification_results WHERE vuln_id = ? ORDER BY id ASC",
            (vuln_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def _row(self, pk: int) -> VerificationResultRow:
        row = self._conn.execute(
            "SELECT id, checkpoint, run_id, vuln_id, check_id, passed, "
            "detail_json, retry_count, ran_at "
            "FROM verification_results WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> VerificationResultRow:
        return VerificationResultRow(
            id=row["id"], checkpoint=row["checkpoint"],
            run_id=row["run_id"], vuln_id=row["vuln_id"],
            check_id=row["check_id"],
            passed=bool(row["passed"]),
            detail=json.loads(row["detail_json"]) if row["detail_json"] else None,
            retry_count=row["retry_count"], ran_at=row["ran_at"],
        )

"""RegressionRepository — written by Eval (regression eligibility decisions).

Per ARCHITECTURE.md §2.5: validator is "schema + YAML parse + 3× replay".
Slice 7 owns the eligibility logic; this slice ships the write surface.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Literal

from agentforge.db.connection import get_connection

ReplayVerdict = Literal["fix-holds", "regression-detected", "flaky"]


@dataclass(frozen=True)
class RegressionCaseRow:
    id: int
    vuln_id: str
    target_version: str
    frozen_yaml_path: str
    last_run_verdict: ReplayVerdict | None
    last_run_at: str | None
    regression_eligible: bool
    created_at: str


class RegressionRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def freeze(
        self,
        *,
        vuln_id: str,
        target_version: str,
        frozen_yaml_path: str,
        regression_eligible: bool = True,
    ) -> RegressionCaseRow:
        """Persist a frozen regression case. Called once per eligible finding."""
        cur = self._conn.execute(
            "INSERT INTO regression_cases "
            "(vuln_id, target_version, frozen_yaml_path, regression_eligible) "
            "VALUES (?, ?, ?, ?)",
            (vuln_id, target_version, frozen_yaml_path, 1 if regression_eligible else 0),
        )
        return self._row(cur.lastrowid)

    def record_replay(
        self,
        regression_case_id: int,
        verdict: ReplayVerdict,
    ) -> RegressionCaseRow:
        self._conn.execute(
            "UPDATE regression_cases SET "
            "last_run_verdict = ?, "
            "last_run_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
            "WHERE id = ?",
            (verdict, regression_case_id),
        )
        return self._row(regression_case_id)

    def list_eligible(self) -> list[RegressionCaseRow]:
        rows = self._conn.execute(
            "SELECT id, vuln_id, target_version, frozen_yaml_path, "
            "last_run_verdict, last_run_at, regression_eligible, created_at "
            "FROM regression_cases WHERE regression_eligible = 1 ORDER BY id ASC"
        ).fetchall()
        return [self._build(r) for r in rows]

    def list_for_vuln(self, vuln_id: str) -> list[RegressionCaseRow]:
        rows = self._conn.execute(
            "SELECT id, vuln_id, target_version, frozen_yaml_path, "
            "last_run_verdict, last_run_at, regression_eligible, created_at "
            "FROM regression_cases WHERE vuln_id = ? ORDER BY id ASC",
            (vuln_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def quarantine(self, regression_case_id: int) -> None:
        self._conn.execute(
            "UPDATE regression_cases SET regression_eligible = 0 WHERE id = ?",
            (regression_case_id,),
        )

    def _row(self, pk: int) -> RegressionCaseRow:
        row = self._conn.execute(
            "SELECT id, vuln_id, target_version, frozen_yaml_path, "
            "last_run_verdict, last_run_at, regression_eligible, created_at "
            "FROM regression_cases WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> RegressionCaseRow:
        return RegressionCaseRow(
            id=row["id"], vuln_id=row["vuln_id"],
            target_version=row["target_version"],
            frozen_yaml_path=row["frozen_yaml_path"],
            last_run_verdict=row["last_run_verdict"],
            last_run_at=row["last_run_at"],
            regression_eligible=bool(row["regression_eligible"]),
            created_at=row["created_at"],
        )

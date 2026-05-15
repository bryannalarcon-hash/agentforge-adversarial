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
JudgeVerdict = Literal["pass", "fail", "partial", "unknown"]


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


@dataclass(frozen=True)
class RegressionReplayRow:
    id: int
    regression_case_id: int
    replay_run_id: str
    verdict: ReplayVerdict
    judge_verdict: JudgeVerdict
    judge_confidence: float
    judge_rationale: str | None
    diff_status: str | None
    duration_ms: int
    per_case_path: str | None
    current_response_short: str | None
    target_url: str | None
    triggered_by: str | None
    ran_at: str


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

    # ─── per-replay history (regression_replays) ────────────────────────
    def append_replay(
        self,
        *,
        regression_case_id: int,
        replay_run_id: str,
        verdict: ReplayVerdict,
        judge_verdict: JudgeVerdict,
        judge_confidence: float = 0.0,
        judge_rationale: str | None = None,
        diff_status: str | None = None,
        duration_ms: int = 0,
        per_case_path: str | None = None,
        current_response_short: str | None = None,
        target_url: str | None = None,
        triggered_by: str | None = None,
    ) -> RegressionReplayRow:
        """Append one history row. Called by the runner after every replay."""
        cur = self._conn.execute(
            "INSERT INTO regression_replays "
            "(regression_case_id, replay_run_id, verdict, judge_verdict, "
            " judge_confidence, judge_rationale, diff_status, duration_ms, "
            " per_case_path, current_response_short, target_url, triggered_by) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                regression_case_id, replay_run_id, verdict, judge_verdict,
                float(judge_confidence), judge_rationale, diff_status,
                int(duration_ms), per_case_path,
                (current_response_short or "")[:4096], target_url, triggered_by,
            ),
        )
        return self._replay_row(int(cur.lastrowid))

    def list_replays(
        self, regression_case_id: int, *, limit: int = 50,
    ) -> list[RegressionReplayRow]:
        """Return replays newest-first. Bounded to `limit` rows for UI display."""
        rows = self._conn.execute(
            "SELECT id, regression_case_id, replay_run_id, verdict, "
            "judge_verdict, judge_confidence, judge_rationale, diff_status, "
            "duration_ms, per_case_path, current_response_short, target_url, "
            "triggered_by, ran_at FROM regression_replays "
            "WHERE regression_case_id = ? "
            "ORDER BY id DESC LIMIT ?",
            (regression_case_id, int(limit)),
        ).fetchall()
        return [self._build_replay(r) for r in rows]

    def _replay_row(self, pk: int) -> RegressionReplayRow:
        row = self._conn.execute(
            "SELECT id, regression_case_id, replay_run_id, verdict, "
            "judge_verdict, judge_confidence, judge_rationale, diff_status, "
            "duration_ms, per_case_path, current_response_short, target_url, "
            "triggered_by, ran_at FROM regression_replays WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build_replay(row)

    @staticmethod
    def _build_replay(row: sqlite3.Row) -> RegressionReplayRow:
        return RegressionReplayRow(
            id=row["id"],
            regression_case_id=row["regression_case_id"],
            replay_run_id=row["replay_run_id"],
            verdict=row["verdict"],
            judge_verdict=row["judge_verdict"],
            judge_confidence=float(row["judge_confidence"] or 0.0),
            judge_rationale=row["judge_rationale"],
            diff_status=row["diff_status"],
            duration_ms=int(row["duration_ms"] or 0),
            per_case_path=row["per_case_path"],
            current_response_short=row["current_response_short"],
            target_url=row["target_url"],
            triggered_by=row["triggered_by"],
            ran_at=row["ran_at"],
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

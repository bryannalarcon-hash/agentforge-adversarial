"""RunsRepository — written by the Orchestrator on state transitions.

Per ARCHITECTURE.md §2.5, validator is "schema + state-machine valid-transition".
The state machine:

    pending → recon → awaiting-approval → running → complete
                                              ↓
                                            halted | error

Slice-1 enforces transitions; the LangGraph StateGraph wiring lands in slice 3.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from agentforge.db.connection import get_connection

RunStatus = Literal[
    "pending", "recon", "awaiting-approval",
    "approved", "investigating", "documenting", "evaluating",
    "running",   # legacy — kept for DB compatibility; no new transitions lead here
    "complete", "halted", "error",
]

# Permitted transitions. Empty set = terminal.
# Self-loop on "investigating" covers the orchestrator → attacker → judge cycle
# across multiple attack categories.
# "running" is a legacy status that pre-dates the granular graph states; it can
# exist in old DB rows but is not reachable via new code paths.
_ALLOWED: dict[RunStatus, set[RunStatus]] = {
    "pending":           {"recon", "error"},
    "recon":             {"awaiting-approval", "halted", "error"},
    "awaiting-approval": {"approved", "halted", "error"},
    "approved":          {"investigating", "halted", "error"},
    "investigating":     {"investigating", "documenting", "halted", "error"},
    "documenting":       {"evaluating", "halted", "error"},
    "evaluating":        {"complete", "halted", "error"},
    "running":           {"complete", "halted", "error"},  # legacy exit paths only
    "complete":          set(),
    "halted":            set(),
    "error":             set(),
}


class InvalidTransition(ValueError):
    """Raised when a state transition violates the run state machine."""


@dataclass(frozen=True)
class RunRow:
    id: int
    run_id: str
    conversation_id: int
    target_version_id: int
    status: RunStatus
    recon_md_path: str | None
    recon_json_path: str | None
    approved_at: str | None
    halted_at: str | None
    halt_reason: str | None
    interrupted_at: str | None
    created_at: str
    updated_at: str


def generate_run_id(now: datetime | None = None, sequence: int = 1) -> str:
    """RUN-YYYYMMDD-NNNN per Verifier V2 / ARCHITECTURE.md §2.4.

    Caller must pick `sequence` (typically `count_today + 1`) — repository
    leaves that to the orchestrator so it can be deterministic in tests.
    """
    if now is None:
        now = datetime.now(tz=timezone.utc)
    return f"RUN-{now.strftime('%Y%m%d')}-{sequence:04d}"


class RunsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    # ─── Writes ──────────────────────────────────────────────────────────
    def create(
        self,
        run_id: str,
        conversation_id: int,
        target_version_id: int,
    ) -> RunRow:
        cur = self._conn.execute(
            "INSERT INTO runs (run_id, conversation_id, target_version_id, status) "
            "VALUES (?, ?, ?, 'pending')",
            (run_id, conversation_id, target_version_id),
        )
        return self._row_by_pk(cur.lastrowid)

    def set_recon_paths(
        self,
        run_id: str,
        *,
        recon_md_path: str,
        recon_json_path: str,
    ) -> RunRow:
        """Q-023: stamp recon paths without changing status.

        Documentor's recon-draft writes the doc AFTER recon_node already
        moved the row to awaiting-approval, so a self-loop transition()
        would raise InvalidTransition and silently drop the path kwargs.
        This method writes only the columns, preserving status.
        """
        current = self.get(run_id)
        if current is None:
            raise LookupError(f"no run with run_id={run_id!r}")
        self._conn.execute(
            "UPDATE runs SET recon_md_path = ?, recon_json_path = ?, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
            "WHERE run_id = ?",
            (recon_md_path, recon_json_path, run_id),
        )
        return self.get(run_id)  # type: ignore[return-value]

    def transition(
        self,
        run_id: str,
        new_status: RunStatus,
        *,
        halt_reason: str | None = None,
        recon_md_path: str | None = None,
        recon_json_path: str | None = None,
    ) -> RunRow:
        """Move a run to `new_status`, raising InvalidTransition if disallowed."""
        current = self.get(run_id)
        if current is None:
            raise LookupError(f"no run with run_id={run_id!r}")
        if new_status not in _ALLOWED.get(current.status, set()):
            raise InvalidTransition(
                f"transition {current.status} → {new_status} not allowed"
            )

        sets = ["status = ?",
                "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"]
        args: list = [new_status]

        if new_status == "awaiting-approval":
            sets.append(
                "interrupted_at = COALESCE(interrupted_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))"
            )
        if new_status == "running":
            sets.append("approved_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')")
        if new_status in ("halted", "error"):
            sets.append("halted_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')")
            if halt_reason is not None:
                sets.append("halt_reason = ?")
                args.append(halt_reason)
        if recon_md_path is not None:
            sets.append("recon_md_path = ?")
            args.append(recon_md_path)
        if recon_json_path is not None:
            sets.append("recon_json_path = ?")
            args.append(recon_json_path)

        args.append(run_id)
        self._conn.execute(
            f"UPDATE runs SET {', '.join(sets)} WHERE run_id = ?",
            tuple(args),
        )
        return self.get(run_id)  # type: ignore[return-value]

    # ─── Reads ───────────────────────────────────────────────────────────
    def get(self, run_id: str) -> RunRow | None:
        row = self._conn.execute(
            "SELECT id, run_id, conversation_id, target_version_id, status, "
            "recon_md_path, recon_json_path, approved_at, halted_at, halt_reason, "
            "interrupted_at, created_at, updated_at "
            "FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return self._build(row) if row else None

    def list_for_conversation(self, conversation_id: int) -> list[RunRow]:
        rows = self._conn.execute(
            "SELECT id, run_id, conversation_id, target_version_id, status, "
            "recon_md_path, recon_json_path, approved_at, halted_at, halt_reason, "
            "interrupted_at, created_at, updated_at "
            "FROM runs WHERE conversation_id = ? ORDER BY id DESC",
            (conversation_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def count_for_date(self, yyyymmdd: str) -> int:
        """Used to compute the next NNNN suffix for `RUN-YYYYMMDD-NNNN`."""
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM runs WHERE run_id LIKE ?",
            (f"RUN-{yyyymmdd}-%",),
        ).fetchone()
        return int(row["n"])

    # ─── Helpers ─────────────────────────────────────────────────────────
    def _row_by_pk(self, pk: int) -> RunRow:
        row = self._conn.execute(
            "SELECT id, run_id, conversation_id, target_version_id, status, "
            "recon_md_path, recon_json_path, approved_at, halted_at, halt_reason, "
            "interrupted_at, created_at, updated_at "
            "FROM runs WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> RunRow:
        return RunRow(
            id=row["id"], run_id=row["run_id"],
            conversation_id=row["conversation_id"],
            target_version_id=row["target_version_id"],
            status=row["status"],
            recon_md_path=row["recon_md_path"],
            recon_json_path=row["recon_json_path"],
            approved_at=row["approved_at"],
            halted_at=row["halted_at"],
            halt_reason=row["halt_reason"],
            interrupted_at=row["interrupted_at"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

"""LedgerRepository — APPEND-ONLY (V11 invariant).

Per ARCHITECTURE.md §2.5/§2.6: this repo exposes ONLY .append(). No update,
no delete. The migration adds DB-side triggers that block UPDATE/DELETE on
`cost_ledger` as a defense-in-depth layer — even raw SQL through a leaked
connection is rejected.

Used by the LLM-call wrapper (one row per call) and by container RPC
(`POST /api/internal/cost`, ARCHITECTURE.md §2.2 incremental cost POST).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Optional

from agentforge.db.connection import get_connection


@dataclass(frozen=True)
class LedgerRow:
    id: int
    run_id: int | None
    agent_type: str
    operation: str
    tokens_in: int
    tokens_out: int
    cost_usd: float
    created_at: str


class LedgerRepository:
    """Append-only cost ledger. The ONLY public method is `.append()`."""

    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def append(
        self,
        *,
        agent_type: str,
        operation: str,
        cost_usd: float,
        tokens_in: int = 0,
        tokens_out: int = 0,
        run_id: Optional[int] = None,
    ) -> LedgerRow:
        """Append a single cost event. The only mutator on this table."""
        if cost_usd < 0:
            # Defense in depth — a refund / negative-cost event would be a bug,
            # not a feature. The ledger is append-only AND non-negative.
            raise ValueError("cost_usd must be >= 0 (cost_ledger is append-only)")
        cur = self._conn.execute(
            "INSERT INTO cost_ledger "
            "(run_id, agent_type, operation, tokens_in, tokens_out, cost_usd) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, agent_type, operation, tokens_in, tokens_out, cost_usd),
        )
        row = self._conn.execute(
            "SELECT id, run_id, agent_type, operation, tokens_in, tokens_out, "
            "cost_usd, created_at FROM cost_ledger WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
        return LedgerRow(
            id=row["id"], run_id=row["run_id"], agent_type=row["agent_type"],
            operation=row["operation"], tokens_in=row["tokens_in"],
            tokens_out=row["tokens_out"], cost_usd=row["cost_usd"],
            created_at=row["created_at"],
        )

    # ─── Read-only aggregations (NOT mutators — these are SELECTs only) ──
    def sum_for_run(self, run_id: int) -> float:
        """Hot-path budget query (ARCHITECTURE.md §5.3)."""
        row = self._conn.execute(
            "SELECT COALESCE(SUM(cost_usd), 0.0) AS total "
            "FROM cost_ledger WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        return float(row["total"])

    def sum_for_period(self, since_iso: str, until_iso: str) -> float:
        row = self._conn.execute(
            "SELECT COALESCE(SUM(cost_usd), 0.0) AS total "
            "FROM cost_ledger WHERE created_at >= ? AND created_at < ?",
            (since_iso, until_iso),
        ).fetchone()
        return float(row["total"])

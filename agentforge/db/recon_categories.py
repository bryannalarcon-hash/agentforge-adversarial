"""ReconRepository — written by Documentor (recon-mode).

Per ARCHITECTURE.md §2.5: validator is "schema + V10". V10 (JSON sidecar
schema validation) lands in slice 6; here we leave the hook for it.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Literal

from agentforge.db.connection import get_connection

SurfaceBucket = Literal["S", "M", "L", "XL"]


@dataclass(frozen=True)
class ReconCategoryRow:
    id: int
    run_id: int
    category: str
    surface_size_bucket: SurfaceBucket
    cost_estimate_usd: float
    approved: bool
    created_at: str


class ReconRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def create(
        self,
        *,
        run_id: int,
        category: str,
        surface_size_bucket: SurfaceBucket,
        cost_estimate_usd: float,
    ) -> ReconCategoryRow:
        cur = self._conn.execute(
            "INSERT INTO recon_categories "
            "(run_id, category, surface_size_bucket, cost_estimate_usd) "
            "VALUES (?, ?, ?, ?)",
            (run_id, category, surface_size_bucket, cost_estimate_usd),
        )
        return self._row(cur.lastrowid)

    def set_approved(self, recon_category_id: int, approved: bool) -> None:
        self._conn.execute(
            "UPDATE recon_categories SET approved = ? WHERE id = ?",
            (1 if approved else 0, recon_category_id),
        )

    def list_for_run(self, run_id: int) -> list[ReconCategoryRow]:
        rows = self._conn.execute(
            "SELECT id, run_id, category, surface_size_bucket, "
            "cost_estimate_usd, approved, created_at "
            "FROM recon_categories WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def _row(self, pk: int) -> ReconCategoryRow:
        row = self._conn.execute(
            "SELECT id, run_id, category, surface_size_bucket, "
            "cost_estimate_usd, approved, created_at "
            "FROM recon_categories WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> ReconCategoryRow:
        return ReconCategoryRow(
            id=row["id"], run_id=row["run_id"], category=row["category"],
            surface_size_bucket=row["surface_size_bucket"],
            cost_estimate_usd=float(row["cost_estimate_usd"]),
            approved=bool(row["approved"]),
            created_at=row["created_at"],
        )

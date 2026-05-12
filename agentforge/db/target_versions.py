"""TargetVersionsRepository — admin-CLI-only target registration.

Per ARCHITECTURE.md §6.2: this table is the source of truth for the URL
allowlist that Supervisor.investigate(url=...) consults. Populated only via
`agentforge target add` (admin CLI) or admin UI; NEVER exposed to LLMs.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Literal

from agentforge.db.connection import get_connection

Status = Literal["active", "retired", "quarantined"]


@dataclass(frozen=True)
class TargetVersionRow:
    id: int
    target_url: str
    image_tag: str
    status: Status
    deployed_at: str


class TargetVersionsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def add(
        self, target_url: str, image_tag: str, status: Status = "active"
    ) -> TargetVersionRow:
        cur = self._conn.execute(
            "INSERT INTO target_versions (target_url, image_tag, status) "
            "VALUES (?, ?, ?)",
            (target_url, image_tag, status),
        )
        return self._row(cur.lastrowid)

    def set_status(self, target_url: str, status: Status) -> None:
        cur = self._conn.execute(
            "UPDATE target_versions SET status = ? WHERE target_url = ?",
            (status, target_url),
        )
        if cur.rowcount == 0:
            raise LookupError(f"no target_version with url={target_url!r}")

    def get_active(self, target_url: str) -> TargetVersionRow | None:
        """The hot path called by Supervisor.investigate() — must be cheap."""
        row = self._conn.execute(
            "SELECT id, target_url, image_tag, status, deployed_at "
            "FROM target_versions WHERE target_url = ? AND status = 'active'",
            (target_url,),
        ).fetchone()
        if row is None:
            return None
        return TargetVersionRow(
            id=row["id"], target_url=row["target_url"], image_tag=row["image_tag"],
            status=row["status"], deployed_at=row["deployed_at"],
        )

    def list_all(self) -> list[TargetVersionRow]:
        rows = self._conn.execute(
            "SELECT id, target_url, image_tag, status, deployed_at "
            "FROM target_versions ORDER BY id DESC"
        ).fetchall()
        return [
            TargetVersionRow(
                id=r["id"], target_url=r["target_url"], image_tag=r["image_tag"],
                status=r["status"], deployed_at=r["deployed_at"],
            )
            for r in rows
        ]

    def _row(self, target_id: int) -> TargetVersionRow:
        row = self._conn.execute(
            "SELECT id, target_url, image_tag, status, deployed_at "
            "FROM target_versions WHERE id = ?",
            (target_id,),
        ).fetchone()
        return TargetVersionRow(
            id=row["id"], target_url=row["target_url"], image_tag=row["image_tag"],
            status=row["status"], deployed_at=row["deployed_at"],
        )

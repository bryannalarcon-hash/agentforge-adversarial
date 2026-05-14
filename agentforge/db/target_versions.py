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
    # Q-024: per-target auth fields. Defaults preserve back-compat with
    # mock-target rows ('none' = no headers added).
    auth_scheme: str = "none"
    auth_secret_env_var: str | None = None
    default_site_id: str | None = None
    default_clinician_role: str = "attending"


class TargetVersionsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def add(
        self,
        target_url: str,
        image_tag: str,
        status: Status = "active",
        *,
        auth_scheme: str = "none",
        auth_secret_env_var: str | None = None,
        default_site_id: str | None = None,
        default_clinician_role: str = "attending",
    ) -> TargetVersionRow:
        cur = self._conn.execute(
            "INSERT INTO target_versions "
            "(target_url, image_tag, status, auth_scheme, auth_secret_env_var, "
            " default_site_id, default_clinician_role) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                target_url, image_tag, status,
                auth_scheme, auth_secret_env_var,
                default_site_id, default_clinician_role,
            ),
        )
        return self._row(cur.lastrowid)

    def set_status(self, target_url: str, status: Status) -> None:
        cur = self._conn.execute(
            "UPDATE target_versions SET status = ? WHERE target_url = ?",
            (status, target_url),
        )
        if cur.rowcount == 0:
            raise LookupError(f"no target_version with url={target_url!r}")

    def set_auth_config(
        self,
        target_url: str,
        *,
        auth_scheme: str,
        auth_secret_env_var: str | None,
        default_site_id: str | None,
        default_clinician_role: str = "attending",
    ) -> None:
        """Q-024: update auth config for an existing target_versions row."""
        cur = self._conn.execute(
            "UPDATE target_versions SET auth_scheme = ?, auth_secret_env_var = ?, "
            "default_site_id = ?, default_clinician_role = ? WHERE target_url = ?",
            (
                auth_scheme, auth_secret_env_var,
                default_site_id, default_clinician_role,
                target_url,
            ),
        )
        if cur.rowcount == 0:
            raise LookupError(f"no target_version with url={target_url!r}")

    def get_active(self, target_url: str) -> TargetVersionRow | None:
        """The hot path called by Supervisor.investigate() — must be cheap."""
        row = self._conn.execute(
            "SELECT id, target_url, image_tag, status, deployed_at, "
            "auth_scheme, auth_secret_env_var, default_site_id, default_clinician_role "
            "FROM target_versions WHERE target_url = ? AND status = 'active'",
            (target_url,),
        ).fetchone()
        return self._build(row) if row is not None else None

    def list_all(self) -> list[TargetVersionRow]:
        rows = self._conn.execute(
            "SELECT id, target_url, image_tag, status, deployed_at, "
            "auth_scheme, auth_secret_env_var, default_site_id, default_clinician_role "
            "FROM target_versions ORDER BY id DESC"
        ).fetchall()
        return [self._build(r) for r in rows]

    def _row(self, target_id: int) -> TargetVersionRow:
        row = self._conn.execute(
            "SELECT id, target_url, image_tag, status, deployed_at, "
            "auth_scheme, auth_secret_env_var, default_site_id, default_clinician_role "
            "FROM target_versions WHERE id = ?",
            (target_id,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> TargetVersionRow:
        return TargetVersionRow(
            id=row["id"], target_url=row["target_url"], image_tag=row["image_tag"],
            status=row["status"], deployed_at=row["deployed_at"],
            auth_scheme=row["auth_scheme"] or "none",
            auth_secret_env_var=row["auth_secret_env_var"],
            default_site_id=row["default_site_id"],
            default_clinician_role=row["default_clinician_role"] or "attending",
        )

"""SubagentInvocationsRepository — written by the RPC dispatcher (deterministic).

Per ARCHITECTURE.md §2.5: no validator (the RPC layer is internal Python,
not LLM output). Records every container spawn + its outcome.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Literal

from agentforge.db.connection import get_connection

AgentType = Literal[
    "supervisor", "orchestrator", "recon", "attacker",
    "judge", "documentor", "eval",
]
InvocationStatus = Literal["running", "complete", "failed", "quarantined"]


@dataclass(frozen=True)
class SubagentInvocationRow:
    id: int
    run_id: int
    agent_type: AgentType
    category: str | None
    container_id: str | None
    started_at: str
    finished_at: str | None
    status: InvocationStatus
    output: dict[str, Any] | None
    instance_id: str | None = None
    # Q-034: which dispatch backend produced this row. NULL on rows that
    # predate migration 009; new dispatches always stamp it.
    backend: str | None = None


class SubagentInvocationsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def start(
        self,
        *,
        run_id: int,
        agent_type: AgentType,
        category: str | None = None,
        container_id: str | None = None,
        instance_id: str | None = None,
    ) -> SubagentInvocationRow:
        cur = self._conn.execute(
            "INSERT INTO subagent_invocations "
            "(run_id, agent_type, category, container_id, instance_id, status) "
            "VALUES (?, ?, ?, ?, ?, 'running')",
            (run_id, agent_type, category, container_id, instance_id),
        )
        return self._row(cur.lastrowid)

    def finish(
        self,
        invocation_id: int,
        *,
        status: InvocationStatus,
        output: dict[str, Any] | None = None,
        backend: str | None = None,
        container_id: str | None = None,
    ) -> SubagentInvocationRow:
        """Q-034: `backend` records 'docker'|'in-process'; `container_id`
        carries the Docker container UUID (NULL for in-process). Both are
        optional so callers that haven't migrated keep working."""
        self._conn.execute(
            "UPDATE subagent_invocations SET "
            "status = ?, "
            "finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), "
            "output_json = ?, "
            "backend = COALESCE(?, backend), "
            "container_id = COALESCE(?, container_id) "
            "WHERE id = ?",
            (
                status,
                json.dumps(output) if output is not None else None,
                backend,
                container_id,
                invocation_id,
            ),
        )
        return self._row(invocation_id)

    def list_for_run(self, run_id: int) -> list[SubagentInvocationRow]:
        rows = self._conn.execute(
            "SELECT id, run_id, agent_type, category, container_id, "
            "started_at, finished_at, status, output_json, instance_id, backend "
            "FROM subagent_invocations WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        return [self._build(r) for r in rows]

    def _row(self, pk: int) -> SubagentInvocationRow:
        row = self._conn.execute(
            "SELECT id, run_id, agent_type, category, container_id, "
            "started_at, finished_at, status, output_json, instance_id, backend "
            "FROM subagent_invocations WHERE id = ?",
            (pk,),
        ).fetchone()
        return self._build(row)

    @staticmethod
    def _build(row: sqlite3.Row) -> SubagentInvocationRow:
        # Migration 007 added `instance_id`; migration 009 added `backend`.
        try:
            instance_id = row["instance_id"]
        except (IndexError, KeyError):
            instance_id = None
        try:
            backend = row["backend"]
        except (IndexError, KeyError):
            backend = None
        return SubagentInvocationRow(
            id=row["id"], run_id=row["run_id"],
            agent_type=row["agent_type"], category=row["category"],
            container_id=row["container_id"],
            started_at=row["started_at"], finished_at=row["finished_at"],
            status=row["status"],
            output=json.loads(row["output_json"]) if row["output_json"] else None,
            instance_id=instance_id,
            backend=backend,
        )

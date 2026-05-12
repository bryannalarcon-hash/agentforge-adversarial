"""MessagesRepository — written by the Supervisor on each chat turn.

Per ARCHITECTURE.md §2.5, validator is "schema only".
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Literal

from agentforge.db.connection import get_connection

Role = Literal["user", "assistant", "system", "tool"]


@dataclass(frozen=True)
class MessageRow:
    id: int
    conversation_id: int
    role: Role
    content: str
    created_at: str


class MessagesRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def append(self, conversation_id: int, role: Role, content: str) -> MessageRow:
        cur = self._conn.execute(
            "INSERT INTO messages (conversation_id, role, content) VALUES (?, ?, ?)",
            (conversation_id, role, content),
        )
        # Touch parent's updated_at — keeps the conversation list ordering correct.
        self._conn.execute(
            "UPDATE conversations SET "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
            (conversation_id,),
        )
        row = self._conn.execute(
            "SELECT id, conversation_id, role, content, created_at "
            "FROM messages WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
        return MessageRow(
            id=row["id"], conversation_id=row["conversation_id"], role=row["role"],
            content=row["content"], created_at=row["created_at"],
        )

    def list_for_conversation(
        self, conversation_id: int, limit: int = 1000
    ) -> list[MessageRow]:
        rows = self._conn.execute(
            "SELECT id, conversation_id, role, content, created_at "
            "FROM messages WHERE conversation_id = ? ORDER BY id ASC LIMIT ?",
            (conversation_id, limit),
        ).fetchall()
        return [
            MessageRow(
                id=r["id"], conversation_id=r["conversation_id"], role=r["role"],
                content=r["content"], created_at=r["created_at"],
            )
            for r in rows
        ]

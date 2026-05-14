"""ConversationsRepository — written by the Supervisor node.

Per ARCHITECTURE.md §2.5, validator is "schema only" — there's no
multi-step state machine here, just CRUD on conversations.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from agentforge.db.connection import get_connection


@dataclass(frozen=True)
class ConversationRow:
    id: int
    user_id: int
    title: str | None
    created_at: str
    updated_at: str
    archived_at: str | None = None


class ConversationsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def create(self, user_id: int, title: str | None = None) -> ConversationRow:
        cur = self._conn.execute(
            "INSERT INTO conversations (user_id, title) VALUES (?, ?)",
            (user_id, title),
        )
        return self._row_by_id(cur.lastrowid)

    def get(self, conversation_id: int) -> ConversationRow | None:
        return self._row_by_id(conversation_id, none_ok=True)

    def list_for_user(
        self,
        user_id: int,
        limit: int = 50,
        *,
        include_archived: bool = False,
    ) -> list[ConversationRow]:
        """Q-022: defaults to active (archived_at IS NULL); pass
        include_archived=True for admin/DB-viewer use."""
        if include_archived:
            rows = self._conn.execute(
                "SELECT id, user_id, title, created_at, updated_at, archived_at "
                "FROM conversations WHERE user_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT id, user_id, title, created_at, updated_at, archived_at "
                "FROM conversations WHERE user_id = ? AND archived_at IS NULL "
                "ORDER BY updated_at DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        return [
            ConversationRow(
                id=r["id"], user_id=r["user_id"], title=r["title"],
                created_at=r["created_at"], updated_at=r["updated_at"],
                archived_at=r["archived_at"],
            )
            for r in rows
        ]

    def archive(self, conversation_id: int) -> None:
        """Q-022: stamp archived_at; raise LookupError if no such row."""
        cur = self._conn.execute(
            "UPDATE conversations SET "
            "archived_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
            "WHERE id = ? AND archived_at IS NULL",
            (conversation_id,),
        )
        if cur.rowcount == 0:
            # Either the row doesn't exist OR it's already archived. Disambiguate.
            existing = self._conn.execute(
                "SELECT id FROM conversations WHERE id = ?", (conversation_id,),
            ).fetchone()
            if existing is None:
                raise LookupError(f"no conversation with id={conversation_id}")
            # Already archived — idempotent no-op.

    def unarchive(self, conversation_id: int) -> None:
        """Restore a soft-archived conversation by clearing archived_at."""
        cur = self._conn.execute(
            "UPDATE conversations SET archived_at = NULL WHERE id = ?",
            (conversation_id,),
        )
        if cur.rowcount == 0:
            raise LookupError(f"no conversation with id={conversation_id}")

    def update_title(self, conversation_id: int, title: str) -> None:
        self._conn.execute(
            "UPDATE conversations SET title = ?, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
            (title, conversation_id),
        )

    def touch(self, conversation_id: int) -> None:
        """Bump updated_at — call after appending a message."""
        self._conn.execute(
            "UPDATE conversations SET "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
            (conversation_id,),
        )

    def _row_by_id(self, conversation_id: int, none_ok: bool = False) -> ConversationRow | None:
        row = self._conn.execute(
            "SELECT id, user_id, title, created_at, updated_at, archived_at "
            "FROM conversations WHERE id = ?",
            (conversation_id,),
        ).fetchone()
        if row is None:
            if none_ok:
                return None
            raise LookupError(f"no conversation with id={conversation_id}")
        return ConversationRow(
            id=row["id"], user_id=row["user_id"], title=row["title"],
            created_at=row["created_at"], updated_at=row["updated_at"],
            archived_at=row["archived_at"],
        )

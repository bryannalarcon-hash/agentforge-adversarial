"""SessionsRepository — server-side session token management.

PRD §12 default 1: cookie HttpOnly+Secure+SameSite=Strict; TTL 12h.
The cookie is the signed session token (itsdangerous, slice 8); this repo
stores the HASH of that token alongside expiry so the server can revoke
without the cleartext.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from agentforge.config import settings
from agentforge.db.connection import get_connection


@dataclass(frozen=True)
class SessionRow:
    id: int
    user_id: int
    token_hash: str
    expires_at: str
    created_at: str


@dataclass(frozen=True)
class IssuedSession:
    session: SessionRow
    token: str   # raw token — only available at issue time; never stored


def _hash_token(token: str) -> str:
    """HMAC-SHA256 the token with session_secret. Hex digest."""
    secret = settings.session_secret.get_secret_value().encode("utf-8")
    return hmac.new(secret, token.encode("utf-8"), hashlib.sha256).hexdigest()


def _now_utc() -> datetime:
    return datetime.now(tz=timezone.utc)


class SessionsRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def issue(self, user_id: int) -> IssuedSession:
        """Issue a new session token for a user. Returns the cleartext token once."""
        token = secrets.token_urlsafe(32)
        token_hash = _hash_token(token)
        expires_at = (_now_utc() + timedelta(hours=settings.session_ttl_hours)).strftime(
            "%Y-%m-%dT%H:%M:%fZ"
        )
        cur = self._conn.execute(
            "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
            (user_id, token_hash, expires_at),
        )
        row = self._conn.execute(
            "SELECT id, user_id, token_hash, expires_at, created_at "
            "FROM sessions WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
        return IssuedSession(
            session=SessionRow(
                id=row["id"], user_id=row["user_id"], token_hash=row["token_hash"],
                expires_at=row["expires_at"], created_at=row["created_at"],
            ),
            token=token,
        )

    def resolve(self, token: str) -> SessionRow | None:
        """Look up an active session by raw token. Returns None if expired or missing."""
        token_hash = _hash_token(token)
        row = self._conn.execute(
            "SELECT id, user_id, token_hash, expires_at, created_at "
            "FROM sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        # Compare ISO-8601 lexicographically — both are UTC, both same format.
        now_iso = _now_utc().strftime("%Y-%m-%dT%H:%M:%fZ")
        if row["expires_at"] <= now_iso:
            return None
        return SessionRow(
            id=row["id"], user_id=row["user_id"], token_hash=row["token_hash"],
            expires_at=row["expires_at"], created_at=row["created_at"],
        )

    def revoke(self, token: str) -> None:
        token_hash = _hash_token(token)
        self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def revoke_all_for_user(self, user_id: int) -> int:
        cur = self._conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        return cur.rowcount

    def purge_expired(self) -> int:
        """Housekeeping. Slice 9 wires this to a periodic task."""
        now_iso = _now_utc().strftime("%Y-%m-%dT%H:%M:%fZ")
        cur = self._conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
        return cur.rowcount

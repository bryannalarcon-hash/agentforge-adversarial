"""UsersRepository — admin-CLI-only account creation.

Per PRD §12 default 1: account creation is `agentforge user add <email>`.
No self-service signup, no password reset. Admin re-runs the CLI to rotate.

scrypt parameters chosen per OWASP 2024 guidance: N=2**15, r=8, p=1,
producing ~64ms hash time on a 2024-class laptop core.
"""

from __future__ import annotations

import base64
import os
import secrets
import sqlite3
from dataclasses import dataclass
from typing import Literal

import scrypt

from agentforge.db.connection import get_connection

# scrypt parameters — store with the hash so we can change them later
# without breaking older accounts.
_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 64
_SALT_BYTES = 16


def _hash_password(password: str, salt: bytes | None = None) -> str:
    """scrypt-hash a password. Output format: `scrypt$N$r$p$<b64salt>$<b64hash>`."""
    if salt is None:
        salt = os.urandom(_SALT_BYTES)
    raw = scrypt.hash(
        password.encode("utf-8"),
        salt,
        N=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        buflen=_SCRYPT_DKLEN,
    )
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N,
        _SCRYPT_R,
        _SCRYPT_P,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(raw).decode("ascii"),
    )


def _verify_password(password: str, stored: str) -> bool:
    try:
        prefix, n_s, r_s, p_s, b64salt, b64hash = stored.split("$")
    except ValueError:
        return False
    if prefix != "scrypt":
        return False
    try:
        n = int(n_s)
        r = int(r_s)
        p = int(p_s)
        salt = base64.b64decode(b64salt)
        expected = base64.b64decode(b64hash)
    except (ValueError, base64.binascii.Error):
        return False
    actual = scrypt.hash(password.encode("utf-8"), salt, N=n, r=r, p=p, buflen=len(expected))
    return secrets.compare_digest(actual, expected)


def _generate_temp_password() -> str:
    """26-char URL-safe random — printed once to the operator."""
    return secrets.token_urlsafe(20)


@dataclass(frozen=True)
class UserRow:
    id: int
    email: str
    role: Literal["admin", "member"]
    created_at: str


@dataclass(frozen=True)
class CreatedUser:
    user: UserRow
    temp_password: str  # printed to operator exactly once; never stored in cleartext


class UsersRepository:
    """Minimal-surface API per ARCHITECTURE.md §2.6."""

    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    # ─── Writes ──────────────────────────────────────────────────────────
    def create(
        self,
        email: str,
        role: Literal["admin", "member"] = "member",
    ) -> CreatedUser:
        """Create a user with a freshly-generated temp password.

        Returns CreatedUser containing the cleartext temp_password — the
        CLI prints this once and the operator hands it to the user.
        """
        temp = _generate_temp_password()
        hashed = _hash_password(temp)
        cur = self._conn.execute(
            "INSERT INTO users (email, scrypt_hash, role) VALUES (?, ?, ?)",
            (email.lower().strip(), hashed, role),
        )
        row = self._conn.execute(
            "SELECT id, email, role, created_at FROM users WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
        return CreatedUser(
            user=UserRow(id=row["id"], email=row["email"], role=row["role"],
                         created_at=row["created_at"]),
            temp_password=temp,
        )

    def rotate_password(self, email: str) -> str:
        """Reset to a new temp password; returns the cleartext (printed once)."""
        temp = _generate_temp_password()
        hashed = _hash_password(temp)
        cur = self._conn.execute(
            "UPDATE users SET scrypt_hash = ?, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
            "WHERE email = ?",
            (hashed, email.lower().strip()),
        )
        if cur.rowcount == 0:
            raise LookupError(f"no user with email {email!r}")
        return temp

    # ─── Reads ───────────────────────────────────────────────────────────
    def get_by_email(self, email: str) -> UserRow | None:
        row = self._conn.execute(
            "SELECT id, email, role, created_at FROM users WHERE email = ?",
            (email.lower().strip(),),
        ).fetchone()
        if row is None:
            return None
        return UserRow(id=row["id"], email=row["email"], role=row["role"],
                       created_at=row["created_at"])

    def verify_credentials(self, email: str, password: str) -> UserRow | None:
        """Return the UserRow on a successful login, else None."""
        row = self._conn.execute(
            "SELECT id, email, role, scrypt_hash, created_at FROM users WHERE email = ?",
            (email.lower().strip(),),
        ).fetchone()
        if row is None:
            return None
        if not _verify_password(password, row["scrypt_hash"]):
            return None
        return UserRow(id=row["id"], email=row["email"], role=row["role"],
                       created_at=row["created_at"])

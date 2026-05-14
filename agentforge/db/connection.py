"""SQLite connection helper.

Responsibilities:
- Resolve `database_url` from `agentforge.config.settings`.
- Open a sqlite3 connection with sane PRAGMAs (foreign_keys ON, WAL).
- Load the `sqlite-vec` extension on every fresh connection.
- Provide a `transaction()` context manager.
- Provide `init_database()` that runs all numbered SQL migrations in
  `agentforge/db/migrations/` in order, idempotently.

The migration runner is intentionally simple — numbered SQL files,
tracked in a `_schema_migrations` table. This is lighter than Alembic
and matches the slice-1 spec's "if Alembic feels heavy" path.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from importlib import resources
from pathlib import Path
from typing import Iterator
from urllib.parse import urlparse

import sqlite_vec

from agentforge.config import settings


# ─── DSN → filesystem path ────────────────────────────────────────────────


def _resolve_db_path(database_url: str) -> Path:
    """Map an SQLite DSN like `sqlite:///data/agentforge.db` to a Path.

    Accepts:
        sqlite:///relative/path.db    → Path("relative/path.db")
        sqlite:////abs/path.db        → Path("/abs/path.db")
        sqlite:///:memory:            → Path(":memory:")
        :memory:                      → Path(":memory:")
        /abs/path.db                  → Path("/abs/path.db")
    """
    if database_url == ":memory:" or database_url.endswith(":memory:"):
        return Path(":memory:")

    if database_url.startswith("sqlite:"):
        parsed = urlparse(database_url)
        # Per RFC + sqlalchemy convention: sqlite:/// → empty netloc, path starts with /
        # For relative paths the SQLAlchemy form is `sqlite:///relative/path` which
        # urlparse leaves as path="/relative/path" — strip the leading slash IF the
        # next char isn't another slash (which would mean absolute).
        path = parsed.path
        if path.startswith("//"):
            return Path(path[1:])  # absolute (sqlite:////abs/path)
        if path.startswith("/"):
            # Could be either absolute or sqlalchemy-relative. Disambiguate by
            # checking if the resolved path's parent exists and is a directory.
            # Heuristic: SQLAlchemy convention is `sqlite:///relative` for relative,
            # `sqlite:////absolute` for absolute. We honor that.
            return Path(path[1:])  # treat single-leading-slash as relative
        return Path(path)

    return Path(database_url)


# ─── Connection factory ───────────────────────────────────────────────────


def get_connection(database_url: str | None = None) -> sqlite3.Connection:
    """Open a sqlite3 connection with PRAGMAs, sqlite-vec, and Row factory.

    The caller owns the connection lifecycle — close it when done. Most
    callers should use `transaction()` instead.
    """
    db_path = _resolve_db_path(database_url or settings.database_url)
    if str(db_path) != ":memory:":
        db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(
        str(db_path),
        isolation_level=None,        # autocommit; we use explicit BEGIN/COMMIT
        check_same_thread=False,
        detect_types=sqlite3.PARSE_DECLTYPES,
    )
    conn.row_factory = sqlite3.Row

    # Load sqlite-vec extension. ARCHITECTURE.md §2.4 requires this for
    # the threat_chunks vector index.
    conn.enable_load_extension(True)
    sqlite_vec.load(conn)
    conn.enable_load_extension(False)

    # Sane defaults — PRAGMAs persist across connections via WAL mode but
    # foreign_keys is per-connection.
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    # Wait up to 10s when another writer holds the DB lock instead of raising
    # OperationalError immediately. The agent graph opens many short-lived
    # connections during a single run (Q-001/Q-006 transitions, Q-015 cost
    # lookups, etc.); without a busy_timeout these contend under load.
    conn.execute("PRAGMA busy_timeout = 10000")

    return conn


@contextmanager
def transaction(conn: sqlite3.Connection | None = None) -> Iterator[sqlite3.Connection]:
    """BEGIN ... COMMIT (or ROLLBACK on exception).

    If `conn` is None, opens (and closes) a fresh connection.
    """
    owns_connection = conn is None
    if conn is None:
        conn = get_connection()
    try:
        conn.execute("BEGIN")
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        if owns_connection:
            conn.close()


# ─── Migrations ───────────────────────────────────────────────────────────


_MIGRATION_FILENAME_RE = re.compile(r"^(\d{3,})_.+\.sql$")


def _migration_files() -> list[tuple[int, str, str]]:
    """Return [(version, filename, sql_text), ...] sorted by version."""
    out: list[tuple[int, str, str]] = []
    # Use importlib.resources so this works post-install too.
    pkg = resources.files("agentforge.db.migrations")
    for entry in pkg.iterdir():
        name = entry.name
        m = _MIGRATION_FILENAME_RE.match(name)
        if not m:
            continue
        version = int(m.group(1))
        sql_text = entry.read_text(encoding="utf-8")
        out.append((version, name, sql_text))
    out.sort(key=lambda r: r[0])
    return out


def _ensure_migration_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS _schema_migrations (
            version     INTEGER PRIMARY KEY,
            filename    TEXT    NOT NULL,
            applied_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        )
        """
    )


def _applied_versions(conn: sqlite3.Connection) -> set[int]:
    rows = conn.execute("SELECT version FROM _schema_migrations").fetchall()
    return {r["version"] for r in rows}


def init_database(database_url: str | None = None) -> dict[str, int]:
    """Idempotently apply all pending migrations.

    Returns a small report dict: `{"applied": N, "skipped": M, "total_tables": T}`
    suitable for printing from the CLI.
    """
    conn = get_connection(database_url)
    try:
        _ensure_migration_table(conn)
        already = _applied_versions(conn)
        applied = 0
        skipped = 0
        for version, filename, sql_text in _migration_files():
            if version in already:
                skipped += 1
                continue
            # SQLite executescript() runs multi-statement SQL outside an
            # explicit transaction; that's fine for DDL.
            conn.executescript(sql_text)
            conn.execute(
                "INSERT INTO _schema_migrations (version, filename) VALUES (?, ?)",
                (version, filename),
            )
            applied += 1

        # Count user tables for the CLI "X tables present" status line.
        rows = conn.execute(
            """
            SELECT COUNT(*) AS n FROM sqlite_master
            WHERE type='table' AND name NOT LIKE 'sqlite_%'
              AND name NOT LIKE '_schema_%'
            """
        ).fetchone()
        return {
            "applied": applied,
            "skipped": skipped,
            "total_tables": int(rows["n"]),
        }
    finally:
        conn.close()

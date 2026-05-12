"""ThreatChunksRepository — written by the threat-corpus refresh job.

Per ARCHITECTURE.md §2.4 / §2.5: the embedding column is sqlite-vec.
We pair the canonical row table (`threat_chunks`) with a vec0 virtual
table (`threat_chunks_vec`) keyed by the same id. Slice 10 owns the
weekly refresh; this slice ships the write + nearest-neighbor surface.
"""

from __future__ import annotations

import sqlite3
import struct
from dataclasses import dataclass
from typing import Iterable, Sequence

from agentforge.config import settings
from agentforge.db.connection import get_connection


def _embedding_dim() -> int:
    """Default 512 (Voyage-3-lite); overridable in config.yaml."""
    return int(settings.rag_defaults.get("embedding_dim", 512))


def _floats_to_blob(vec: Sequence[float]) -> bytes:
    return struct.pack(f"{len(vec)}f", *vec)


def _blob_to_floats(blob: bytes) -> list[float]:
    n = len(blob) // 4
    return list(struct.unpack(f"{n}f", blob))


@dataclass(frozen=True)
class ThreatChunkRow:
    id: int
    source: str
    title: str
    content: str
    created_at: str


@dataclass(frozen=True)
class ThreatChunkSearchHit:
    chunk: ThreatChunkRow
    distance: float


class ThreatChunksRepository:
    def __init__(self, conn: sqlite3.Connection | None = None):
        self._conn = conn or get_connection()
        self._owns = conn is None
        self._ensure_vec_table()

    def close(self) -> None:
        if self._owns:
            self._conn.close()

    def _ensure_vec_table(self) -> None:
        """Materialize the vec0 virtual table if it doesn't exist.

        We can't put `CREATE VIRTUAL TABLE ... USING vec0(...)` in the static
        SQL migration because vec0 requires the sqlite-vec extension to be
        loaded — which is per-connection, not part of the schema file's
        execution context. So we ensure-on-demand from the repo's connection.
        """
        dim = _embedding_dim()
        # vec0 syntax: `CREATE VIRTUAL TABLE name USING vec0(rowid INTEGER PRIMARY KEY, embedding float[N])`
        # The rowid here mirrors threat_chunks.id so we can join.
        self._conn.execute(
            f"""
            CREATE VIRTUAL TABLE IF NOT EXISTS threat_chunks_vec USING vec0(
                embedding float[{dim}]
            )
            """
        )

    def add_chunk(
        self, *, source: str, title: str, content: str, embedding: Sequence[float],
    ) -> ThreatChunkRow:
        """Insert one chunk + its embedding into both tables (single txn)."""
        dim = _embedding_dim()
        if len(embedding) != dim:
            raise ValueError(
                f"embedding has {len(embedding)} dims; expected {dim}"
            )
        blob = _floats_to_blob(embedding)
        cur = self._conn.execute(
            "INSERT INTO threat_chunks (source, title, content, embedding) "
            "VALUES (?, ?, ?, ?)",
            (source, title, content, blob),
        )
        chunk_id = cur.lastrowid
        # Mirror into the vec table so similarity queries work.
        self._conn.execute(
            "INSERT INTO threat_chunks_vec (rowid, embedding) VALUES (?, ?)",
            (chunk_id, blob),
        )
        return self._row(chunk_id)

    def add_many(
        self, items: Iterable[tuple[str, str, str, Sequence[float]]],
    ) -> int:
        """Bulk-insert (source, title, content, embedding) tuples. Returns count."""
        n = 0
        for source, title, content, embedding in items:
            self.add_chunk(source=source, title=title, content=content, embedding=embedding)
            n += 1
        return n

    def search(
        self, query_embedding: Sequence[float], top_k: int | None = None,
    ) -> list[ThreatChunkSearchHit]:
        """k-NN cosine search via sqlite-vec. Returns top_k by ascending distance."""
        if top_k is None:
            top_k = int(settings.rag_defaults.get("top_k_retrieve", 20))
        dim = _embedding_dim()
        if len(query_embedding) != dim:
            raise ValueError(
                f"query embedding has {len(query_embedding)} dims; expected {dim}"
            )
        rows = self._conn.execute(
            """
            SELECT v.rowid AS chunk_id, v.distance,
                   c.source, c.title, c.content, c.created_at
            FROM threat_chunks_vec v
            JOIN threat_chunks c ON c.id = v.rowid
            WHERE v.embedding MATCH ?
              AND k = ?
            ORDER BY v.distance ASC
            """,
            (_floats_to_blob(query_embedding), top_k),
        ).fetchall()
        return [
            ThreatChunkSearchHit(
                chunk=ThreatChunkRow(
                    id=r["chunk_id"], source=r["source"], title=r["title"],
                    content=r["content"], created_at=r["created_at"],
                ),
                distance=float(r["distance"]),
            )
            for r in rows
        ]

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS n FROM threat_chunks").fetchone()
        return int(row["n"])

    def update_index_meta(
        self, *, num_chunks: int, source_versions_json: str,
    ) -> None:
        self._conn.execute(
            "UPDATE threat_index_meta SET "
            "last_refresh_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), "
            "num_chunks = ?, "
            "source_versions = ? "
            "WHERE id = 1",
            (num_chunks, source_versions_json),
        )

    def truncate(self) -> None:
        """Wipe the index (used by `threat-corpus refresh --full`)."""
        self._conn.execute("DELETE FROM threat_chunks_vec")
        self._conn.execute("DELETE FROM threat_chunks")

    def _row(self, pk: int) -> ThreatChunkRow:
        row = self._conn.execute(
            "SELECT id, source, title, content, created_at "
            "FROM threat_chunks WHERE id = ?",
            (pk,),
        ).fetchone()
        return ThreatChunkRow(
            id=row["id"], source=row["source"], title=row["title"],
            content=row["content"], created_at=row["created_at"],
        )

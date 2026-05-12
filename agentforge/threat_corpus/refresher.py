"""Orchestrate fetch → chunk → embed → write for the threat corpus.

PRD §3 Slice 10 owns this module. The refresher is the single entry
point for both:

  * the admin endpoint `POST /api/threat-corpus/refresh`
  * the CLI `agentforge threat-corpus refresh`
  * (eventually) the weekly cron daemon — gated by PRD §12 default 4

Behavior:
  1. For each requested source, fetch (seed or live) → chunk → embed.
  2. Wipe the existing index and bulk-insert (slice-10 MVP keeps this
     simple; future slices can shift to upsert-by-external_id).
  3. Update `threat_index_meta` with last_refresh_at, num_chunks, and
     a per-source version map.
  4. After the FIRST non-seed refresh, write the marker file so a
     future cron daemon knows the operator has consented to live
     fetches (PRD §12 default 4).
  5. Return a `RefreshReport` with per-source counts + errors.

Errors are accumulated per-source rather than aborting the whole job:
a single broken source shouldn't wipe out a known-good corpus. The
refresher only commits the wipe-and-reinsert when at least one source
chunked successfully.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from agentforge.db.connection import get_connection
from agentforge.db.threat_chunks import ThreatChunksRepository
from agentforge.threat_corpus.chunker import Chunk, chunk_source
from agentforge.threat_corpus.embedder import embed_batch
from agentforge.threat_corpus.fetcher import FetchError, fetch_live, fetch_seed
from agentforge.threat_corpus.sources import (
    FIRST_REFRESH_MARKER,
    SEED_SNAPSHOT_DATE,
    SOURCES,
    SourceConfig,
    get_source,
)

log = logging.getLogger(__name__)


@dataclass
class SourceRefreshResult:
    """Per-source outcome the orchestrator collects + the report surfaces."""

    name: str
    db_source: str
    status: str  # "ok" | "error"
    chunks: int = 0
    version: str | None = None
    error: str | None = None


@dataclass
class RefreshReport:
    """End-of-run summary returned by `refresh()`.

    Counts mirror the PRD §3 Slice 10 spec:
        added    — new chunks inserted
        updated  — chunks re-inserted that replaced an existing entry
                   (slice-10 MVP wipes the table, so `updated` is
                   currently always 0; reserved for a future
                   upsert-by-external_id path)
        skipped  — sources requested but skipped (e.g. the source
                   chunked successfully but had zero records)
        errors   — list of human-readable errors, one per failed source
    """

    added: int = 0
    updated: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    sources: list[SourceRefreshResult] = field(default_factory=list)
    used_seed: bool = True
    last_refresh_at: str | None = None

    def to_json(self) -> dict:
        """Operator-facing JSON shape — used by the admin endpoint + CLI."""
        return {
            "added": self.added,
            "updated": self.updated,
            "skipped": self.skipped,
            "errors": list(self.errors),
            "used_seed": self.used_seed,
            "last_refresh_at": self.last_refresh_at,
            "sources": [
                {
                    "name": s.name,
                    "db_source": s.db_source,
                    "status": s.status,
                    "chunks": s.chunks,
                    "version": s.version,
                    "error": s.error,
                }
                for s in self.sources
            ],
        }


def _resolve_requested(sources: list[str] | None) -> list[SourceConfig]:
    if sources is None:
        return list(SOURCES)
    return [get_source(name) for name in sources]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%fZ")


def refresh(
    sources: list[str] | None = None,
    *,
    use_seed: bool = True,
) -> RefreshReport:
    """Run a full refresh cycle. See module docstring.

    Args:
        sources: optional list of source names (matches `SOURCES[*].name`);
                 None refreshes every source.
        use_seed: if True (default) read the offline snapshot; else pull
                  via live HTTP through the egress allowlist wrapper.
    """
    requested = _resolve_requested(sources)
    report = RefreshReport(used_seed=use_seed)

    # Phase 1: fetch + chunk every source. Accumulate chunks AND errors
    # so we can decide whether to commit the wipe-and-reinsert.
    all_chunks: list[Chunk] = []
    per_source_chunks: dict[str, int] = {}
    version_for_source: dict[str, str] = {}

    for src in requested:
        try:
            if use_seed:
                raw = fetch_seed(src)
                version = SEED_SNAPSHOT_DATE
            else:
                raw = fetch_live(src)
                # Live mode — we don't have a published version field
                # universally, so stamp the refresh time as the version.
                version = _now_iso()
            chunks = chunk_source(src, raw)
        except FetchError as exc:
            log.warning("fetch failed: source=%s err=%s", src.name, exc)
            report.sources.append(SourceRefreshResult(
                name=src.name, db_source=src.db_source,
                status="error", error=str(exc),
            ))
            report.errors.append(f"{src.name}: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001 — keep refresh resilient
            log.exception("chunk failed: source=%s", src.name)
            report.sources.append(SourceRefreshResult(
                name=src.name, db_source=src.db_source,
                status="error", error=f"chunk: {exc}",
            ))
            report.errors.append(f"{src.name}: chunk error: {exc}")
            continue

        if not chunks:
            log.info("source=%s yielded zero chunks; skipping", src.name)
            report.skipped += 1
            report.sources.append(SourceRefreshResult(
                name=src.name, db_source=src.db_source,
                status="ok", chunks=0, version=version,
            ))
            continue

        per_source_chunks[src.name] = len(chunks)
        version_for_source[src.db_source] = version
        all_chunks.extend(chunks)
        report.sources.append(SourceRefreshResult(
            name=src.name, db_source=src.db_source,
            status="ok", chunks=len(chunks), version=version,
        ))

    if not all_chunks:
        # Nothing chunked — leave the existing index intact so a partial
        # outage doesn't wipe a known-good corpus.
        report.last_refresh_at = None
        return report

    # Phase 2: embed. Single batched call across all sources keeps costs
    # predictable; the embedder splits into _BATCH_SIZE-sized requests.
    texts = [
        f"{c.title}\n\n{c.content}".strip()
        for c in all_chunks
    ]
    embeddings = embed_batch(texts, input_type="document")

    # Phase 3: persist. One transaction; on failure we let the
    # connection's autocommit-with-explicit-BEGIN rollback fire.
    conn = get_connection()
    try:
        conn.execute("BEGIN")
        repo = ThreatChunksRepository(conn=conn)
        repo.truncate()  # MVP: wipe + reinsert; upsert is a future step.
        added = 0
        for chunk, vec in zip(all_chunks, embeddings, strict=True):
            repo.add_chunk(
                source=chunk.db_source,
                title=chunk.title,
                content=chunk.content,
                embedding=vec,
            )
            added += 1
        repo.update_index_meta(
            num_chunks=added,
            source_versions_json=json.dumps(version_for_source, sort_keys=True),
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    report.added = added
    report.last_refresh_at = _now_iso()

    # Phase 4: marker for PRD §12 default 4 — a successful NON-seed
    # refresh signals operator consent for the future cron daemon.
    if not use_seed:
        try:
            FIRST_REFRESH_MARKER.parent.mkdir(parents=True, exist_ok=True)
            FIRST_REFRESH_MARKER.write_text(
                f"first non-seed refresh at {report.last_refresh_at}\n"
                f"sources: {','.join(per_source_chunks.keys())}\n",
                encoding="utf-8",
            )
        except OSError as exc:  # pragma: no cover — covered by EvalSubAgent
            log.warning("failed to write first-refresh marker: %s", exc)

    return report


def first_refresh_done() -> bool:
    """Future-cron-daemon helper — has the operator opted in to live fetch?"""
    return FIRST_REFRESH_MARKER.is_file()


__all__ = [
    "RefreshReport",
    "SourceRefreshResult",
    "first_refresh_done",
    "refresh",
]

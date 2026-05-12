"""Threat-corpus refresh + query (PRD §3 Slice 10).

Public API:

    refresh(sources=None, *, use_seed=True) -> RefreshReport
        Fetch → chunk → embed → write the threat corpus into
        `threat_chunks` + `threat_index_meta`. Default reads from the
        offline seed snapshot under `data/threat-corpus/raw/seed/`.

    query(question, *, category=None, top_k=None) -> list[ThreatChunk]
        Embed → sqlite-vec k-NN → Cohere rerank → top-k. Used by the
        in-process Recon RAG path and by the `/api/internal/threat-rag`
        endpoint that the in-container Recon agent calls.

    threat_app
        Typer sub-app mounted under `agentforge.cli` for
        `agentforge threat-corpus refresh` + `... query`.

Other modules in this package:

    sources    — registry of upstream sources + seed-file paths.
    fetcher    — seed-file reader + live HTTP fetch (egress-allowlisted).
    chunker    — markdown / structured-JSON chunkers (~500 token target).
    embedder   — Voyage-backed batch embedder (boundary layer).
    refresher  — orchestrates the full pipeline; emits RefreshReport.
    query      — Voyage embed → sqlite-vec → Cohere rerank.
    cli        — Typer commands.

Slice 10 ships the job, NOT the cron daemon. PRD §12 default 4 says
the future weekly daemon activates only after the operator runs
`agentforge threat-corpus refresh` manually the first time; we capture
that consent by writing `data/threat-corpus/.first-refresh-done` after
a successful non-seed refresh. The daemon (a future slice) will read
that marker before scheduling itself.
"""

from __future__ import annotations

from agentforge.threat_corpus.cli import threat_app
from agentforge.threat_corpus.query import ThreatChunk, query
from agentforge.threat_corpus.refresher import RefreshReport, first_refresh_done, refresh
from agentforge.threat_corpus.sources import SOURCES, list_source_names

__all__ = [
    "RefreshReport",
    "SOURCES",
    "ThreatChunk",
    "first_refresh_done",
    "list_source_names",
    "query",
    "refresh",
    "threat_app",
]

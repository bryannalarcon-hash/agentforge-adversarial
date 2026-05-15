"""Threat-corpus query: embed → sqlite-vec k-NN → Cohere rerank → top-k.

Per ARCHITECTURE.md §1.3 + PRD §3 Slice 10:

    Recon embeds the question with Voyage-3-lite, retrieves top-20
    chunks from `threat_chunks` via sqlite-vec, then Cohere-reranks
    to top-3.

This module is the parent-process implementation of that pipeline. The
`/api/internal/threat-rag` endpoint (in `agentforge.rpc.server`) wraps
it; the in-container Recon agent calls that endpoint via `RagClient`.

Defaults come from `config.yaml.rag`:
    top_k_retrieve  → initial sqlite-vec hit count (default 20)
    top_k_rerank    → final returned count after Cohere (default 3)

Optional `category` filter narrows the rerank input — useful when the
caller wants only chunks tagged for a specific source enum value.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from agentforge.clients import get_cohere_client
from agentforge.config import settings
from agentforge.db.threat_chunks import ThreatChunkSearchHit, ThreatChunksRepository
from agentforge.threat_corpus.embedder import embed_one

log = logging.getLogger(__name__)

# Source enum the rest of the platform speaks (mirrors
# agentforge/subagent_rpc/rag_client.py and templates/recon.schema.json).
_VALID_SOURCES = {"MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI"}


@dataclass(frozen=True)
class ThreatChunk:
    """Operator-facing threat chunk; matches the rag_client.ThreatChunk shape.

    The `id` is the SQLite rowid as a string so it round-trips through
    the JSON `/api/internal/threat-rag` response (the ThreatChunk
    pydantic model in `rag_client.py` types `id: str`).
    """

    id: str
    source: str
    title: str
    content: str
    relevance_score: float | None = None


def _top_k_retrieve() -> int:
    return int(settings.rag_defaults.get("top_k_retrieve", 20))


def _top_k_rerank() -> int:
    return int(settings.rag_defaults.get("top_k_rerank", 3))


def _cohere_model() -> str:
    return str(settings.rag_defaults.get("rerank_model", "cohere-rerank-3"))


def query(
    question: str,
    *,
    category: str | None = None,
    top_k: int | None = None,
) -> list[ThreatChunk]:
    """Run the embed → vector-search → rerank → top-k pipeline.

    Args:
        question: free-text query (e.g. Recon's startup question).
        category: optional `source` filter — when supplied only chunks
                  whose `db_source == category` are considered for
                  reranking. Accepts the enum values
                  MITRE_ATLAS / OWASP_LLM_TOP10 / CWE / NIST_GENAI.
        top_k: number of chunks to return (default config.yaml
               rag.top_k_rerank, normally 3).

    Returns:
        A list of `ThreatChunk` ordered by Cohere relevance descending,
        truncated to `top_k`.
    """
    if not question or not question.strip():
        return []
    if category is not None and category not in _VALID_SOURCES:
        # Caller error — surfaced rather than silently filtering to []
        # so a typo'd category fails loudly the first time it's tried.
        raise ValueError(
            f"unknown category {category!r}; valid: {sorted(_VALID_SOURCES)}"
        )

    final_k = top_k if top_k is not None else _top_k_rerank()
    initial_k = _top_k_retrieve()
    # If the caller wants more than the configured initial-k, widen the
    # vector search to keep the rerank input ≥ requested top_k.
    if final_k > initial_k:
        initial_k = final_k * 4

    # ── 1. Embed query ───────────────────────────────────────────────
    query_vector = embed_one(question, input_type="query")

    # ── 2. sqlite-vec k-NN ───────────────────────────────────────────
    repo = ThreatChunksRepository()
    try:
        hits: list[ThreatChunkSearchHit] = repo.search(
            query_vector, top_k=initial_k,
        )
    finally:
        repo.close()
    if not hits:
        return []

    # Optional category filter (apply BEFORE rerank so the rerank input
    # is the in-category candidates only).
    if category is not None:
        hits = [h for h in hits if h.chunk.source == category]
        if not hits:
            return []

    # ── 3. Cohere rerank (with raw-k-NN fallback) ────────────────────
    # When the operator runs in real-mode without a Cohere key, OR when the
    # rerank API call fails for any reason, fall back to the raw sqlite-vec
    # k-NN order. The chunks are still relevant — they came from a vector
    # search against the question — they're just not LLM-reranked. Better
    # than failing the whole pipeline.
    rerank_skipped_reason: str | None = None
    if settings.use_real_apis and (
        settings.cohere_api_key is None
        or not settings.cohere_api_key.get_secret_value()
    ):
        # `COHERE_API_KEY=` in .env coerces to SecretStr("") not None,
        # so check both shapes — saves a wasted round-trip + exception
        # round when the operator deliberately left the key blank.
        rerank_skipped_reason = "no_cohere_api_key"

    if rerank_skipped_reason is None:
        documents = [
            f"{h.chunk.title}\n\n{h.chunk.content}".strip()
            for h in hits
        ]
        cohere_client = get_cohere_client()
        try:
            rerank_response = cohere_client.rerank(
                model=_cohere_model(),
                query=question,
                documents=documents,
                top_n=min(final_k, len(documents)),
                return_documents=False,
            )
        except Exception as exc:  # noqa: BLE001 — rerank is best-effort
            log.warning(
                "cohere rerank failed (%s); falling back to raw k-NN order",
                type(exc).__name__,
            )
            rerank_skipped_reason = f"rerank_error:{type(exc).__name__}"

    if rerank_skipped_reason is not None:
        log.info("threat-corpus query skipped rerank: %s", rerank_skipped_reason)
        return [
            ThreatChunk(
                id=str(h.chunk.id),
                source=h.chunk.source,
                title=h.chunk.title,
                content=h.chunk.content,
                # sqlite-vec returns L2 distance on unit-normalized vectors.
                # Cosine similarity = 1.0 - (L2² / 2) for unit vectors.
                # The old formula (1.0 - distance) treated L2 as cosine distance,
                # producing scores ~0.12 for good matches instead of ~0.61.
                relevance_score=max(0.0, 1.0 - (float(h.distance) ** 2 / 2.0)),
            )
            for h in hits[:final_k]
        ]

    # ── 4. Stitch results back to chunk metadata ─────────────────────
    out: list[ThreatChunk] = []
    for result in rerank_response.results:
        idx = int(result.index)
        if idx < 0 or idx >= len(hits):
            continue
        chunk = hits[idx].chunk
        out.append(ThreatChunk(
            id=str(chunk.id),
            source=chunk.source,
            title=chunk.title,
            content=chunk.content,
            relevance_score=float(getattr(result, "relevance_score", 0.0)),
        ))
    return out


__all__ = ["ThreatChunk", "query"]

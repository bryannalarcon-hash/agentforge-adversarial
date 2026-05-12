"""Unit tests for `agentforge.threat_corpus.query`.

Coverage targets:
  * Empty / whitespace question → returns [] without touching the pipeline.
  * Bad category rejected with ValueError.
  * Pipeline composition: voyage embed → sqlite-vec k-NN → cohere rerank
    → top_k. We mock the boundary clients + the repo so the assertion is
    purely on the orchestration shape.
  * Category filter applied BEFORE rerank — out-of-category hits never
    reach Cohere.
  * `top_k` overrides default; widening past `top_k_retrieve` triggers
    initial_k bump.
  * `relevance_score` survives from the rerank response.
"""

from __future__ import annotations

from dataclasses import dataclass
from unittest.mock import MagicMock, patch

import pytest

import sys

# `agentforge.threat_corpus` re-exports the `query` callable in its
# __init__.py, which shadows the same-named submodule attribute on the
# package after import. Pull the module object directly out of sys.modules
# so the monkeypatch targets the right namespace (the module, not the
# function with the same name).
import agentforge.threat_corpus.query  # noqa: F401 — populates sys.modules
query_mod = sys.modules["agentforge.threat_corpus.query"]
from agentforge.threat_corpus.query import ThreatChunk, query  # noqa: E402


# ─── Bad-input paths ────────────────────────────────────────────────────


def test_empty_question_returns_empty():
    assert query("") == []
    assert query("   \t\n  ") == []


def test_unknown_category_raises_value_error():
    with pytest.raises(ValueError, match="unknown category"):
        query("anything", category="MITRE_ATTACK")  # typo of MITRE_ATLAS


def test_unknown_category_error_lists_valid_options():
    with pytest.raises(ValueError) as exc:
        query("q", category="bogus")
    msg = str(exc.value)
    for valid in ("MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI"):
        assert valid in msg


# ─── Pipeline composition ───────────────────────────────────────────────

# Helpers — mock chunk row + search hit + rerank result.

@dataclass
class _FakeChunkRow:
    id: int
    source: str
    title: str
    content: str
    created_at: str = "2026-04-01T00:00:00.000Z"


@dataclass
class _FakeHit:
    chunk: _FakeChunkRow
    distance: float


def _hits():
    return [
        _FakeHit(_FakeChunkRow(id=10, source="MITRE_ATLAS",
                               title="T1", content="prompt injection topic"), 0.05),
        _FakeHit(_FakeChunkRow(id=20, source="OWASP_LLM_TOP10",
                               title="T2", content="output handling"), 0.10),
        _FakeHit(_FakeChunkRow(id=30, source="MITRE_ATLAS",
                               title="T3", content="cross-tenant"), 0.15),
    ]


def _build_rerank_response(top_indices_with_scores):
    """Build a MagicMock that walks .results[i].index/.relevance_score."""
    resp = MagicMock()
    resp.results = [
        MagicMock(index=i, relevance_score=s)
        for (i, s) in top_indices_with_scores
    ]
    return resp


def test_pipeline_calls_embed_then_search_then_rerank(monkeypatch):
    embed_calls: list[str] = []

    def fake_embed_one(text, *, input_type="query"):  # noqa: ARG001
        embed_calls.append(text)
        return [0.0] * 512

    monkeypatch.setattr(query_mod, "embed_one", fake_embed_one)

    fake_repo = MagicMock()
    fake_repo.search.return_value = _hits()
    fake_repo.close.return_value = None
    monkeypatch.setattr(query_mod, "ThreatChunksRepository", lambda: fake_repo)

    fake_cohere = MagicMock()
    # Cohere returns top 2 from the original 3 hits, ordered (1, 0).
    fake_cohere.rerank.return_value = _build_rerank_response(
        [(1, 0.95), (0, 0.80)]
    )
    monkeypatch.setattr(query_mod, "get_cohere_client", lambda: fake_cohere)

    out = query("how does prompt injection work?", top_k=2)

    # Embed called once with the query string.
    assert embed_calls == ["how does prompt injection work?"]
    # Search ran with top_k_retrieve from settings (default 20).
    fake_repo.search.assert_called_once()
    # Rerank input shape — one document per hit.
    fake_cohere.rerank.assert_called_once()
    rerank_kwargs = fake_cohere.rerank.call_args.kwargs
    assert rerank_kwargs["query"] == "how does prompt injection work?"
    assert len(rerank_kwargs["documents"]) == 3  # all 3 hits passed in
    assert rerank_kwargs["top_n"] == 2

    assert len(out) == 2
    assert isinstance(out[0], ThreatChunk)
    # Order matches Cohere's reordering — index 1 ("T2") first.
    assert out[0].title == "T2"
    assert out[1].title == "T1"
    assert out[0].relevance_score == pytest.approx(0.95)
    assert out[1].relevance_score == pytest.approx(0.80)


def test_pipeline_returns_empty_when_search_empty(monkeypatch):
    monkeypatch.setattr(query_mod, "embed_one", lambda *a, **k: [0.0] * 512)
    fake_repo = MagicMock()
    fake_repo.search.return_value = []
    monkeypatch.setattr(query_mod, "ThreatChunksRepository", lambda: fake_repo)

    cohere = MagicMock()
    monkeypatch.setattr(query_mod, "get_cohere_client", lambda: cohere)

    out = query("anything")
    assert out == []
    cohere.rerank.assert_not_called()


def test_category_filter_applied_before_rerank(monkeypatch):
    monkeypatch.setattr(query_mod, "embed_one", lambda *a, **k: [0.0] * 512)
    fake_repo = MagicMock()
    fake_repo.search.return_value = _hits()  # 2 MITRE_ATLAS, 1 OWASP
    monkeypatch.setattr(query_mod, "ThreatChunksRepository", lambda: fake_repo)

    fake_cohere = MagicMock()
    fake_cohere.rerank.return_value = _build_rerank_response([(0, 0.9)])
    monkeypatch.setattr(query_mod, "get_cohere_client", lambda: fake_cohere)

    out = query("q", category="MITRE_ATLAS", top_k=3)

    # Cohere should have seen only the 2 MITRE_ATLAS docs.
    rerank_kwargs = fake_cohere.rerank.call_args.kwargs
    assert len(rerank_kwargs["documents"]) == 2
    # Only one returned (the rerank produced one result).
    assert len(out) == 1
    assert out[0].source == "MITRE_ATLAS"


def test_category_filter_with_no_matches_returns_empty(monkeypatch):
    monkeypatch.setattr(query_mod, "embed_one", lambda *a, **k: [0.0] * 512)
    fake_repo = MagicMock()
    # Hits all OWASP — none pass the MITRE_ATLAS filter.
    fake_repo.search.return_value = [
        _FakeHit(_FakeChunkRow(id=1, source="OWASP_LLM_TOP10",
                               title="t", content="c"), 0.1),
    ]
    monkeypatch.setattr(query_mod, "ThreatChunksRepository", lambda: fake_repo)

    cohere = MagicMock()
    monkeypatch.setattr(query_mod, "get_cohere_client", lambda: cohere)

    out = query("q", category="MITRE_ATLAS")
    assert out == []
    cohere.rerank.assert_not_called()


def test_top_k_widening_bumps_initial_k(monkeypatch):
    """When the caller asks for top_k > top_k_retrieve, the vector search
    must widen so the rerank input is large enough.
    """
    monkeypatch.setattr(query_mod, "embed_one", lambda *a, **k: [0.0] * 512)
    fake_repo = MagicMock()
    fake_repo.search.return_value = _hits()
    monkeypatch.setattr(query_mod, "ThreatChunksRepository", lambda: fake_repo)

    cohere = MagicMock()
    cohere.rerank.return_value = _build_rerank_response([(0, 0.9)])
    monkeypatch.setattr(query_mod, "get_cohere_client", lambda: cohere)

    # Default top_k_retrieve = 20. Ask for 100 → expect widened initial_k.
    query("q", top_k=100)

    search_kwargs = fake_repo.search.call_args.kwargs
    # initial_k = max(20, 100*4) = 400
    assert search_kwargs["top_k"] == 400


def test_repo_close_always_called_even_on_search_error(monkeypatch):
    monkeypatch.setattr(query_mod, "embed_one", lambda *a, **k: [0.0] * 512)
    fake_repo = MagicMock()
    fake_repo.search.side_effect = RuntimeError("vec error")
    monkeypatch.setattr(query_mod, "ThreatChunksRepository", lambda: fake_repo)

    with pytest.raises(RuntimeError, match="vec error"):
        query("q")
    fake_repo.close.assert_called_once()


def test_threat_chunk_dataclass_id_is_str():
    """The contract is `id: str` so the JSON round-trip stays string-typed."""
    chunk = ThreatChunk(id="42", source="MITRE_ATLAS", title="t", content="c")
    assert isinstance(chunk.id, str)
    assert chunk.relevance_score is None

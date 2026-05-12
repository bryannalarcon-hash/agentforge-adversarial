"""Unit tests for `agentforge.threat_corpus.embedder`.

Coverage targets:
  * Empty input → empty list (no client call).
  * Batch behavior — long input list is split into batches; embedder still
    returns one vector per input.
  * Output dim matches the configured `rag.embedding_dim`.
  * Mock Voyage client used (deterministic per text).
  * Errors when the client returns wrong-count or wrong-dim vectors.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from agentforge.threat_corpus import embedder


# ─── Empty + base behavior ──────────────────────────────────────────────


def test_embed_batch_empty_returns_empty_no_client_call():
    with patch("agentforge.threat_corpus.embedder.get_voyage_client") as gv:
        out = embedder.embed_batch([])
        assert out == []
        gv.assert_not_called()


def test_embed_batch_returns_one_vector_per_input():
    texts = ["a", "b", "c"]
    out = embedder.embed_batch(texts)
    assert len(out) == 3
    # Default 512 dims (Voyage-3-lite).
    for v in out:
        assert len(v) == 512
        assert all(isinstance(x, float) for x in v)


def test_embed_batch_is_deterministic_per_text():
    a = embedder.embed_batch(["same string"])
    b = embedder.embed_batch(["same string"])
    assert a == b


def test_embed_batch_different_texts_different_vectors():
    out = embedder.embed_batch(["alpha", "beta"])
    assert out[0] != out[1]


# ─── Batching ───────────────────────────────────────────────────────────


def test_embed_batch_splits_into_batches_of_32():
    """100 inputs → at least 4 calls (100 / 32 = 4 batches: 32, 32, 32, 4)."""
    texts = [f"text-{i}" for i in range(100)]
    with patch.object(
        embedder, "get_voyage_client",
        wraps=embedder.get_voyage_client,
    ) as wrapped:
        # Capture the underlying client to count its `embed` calls.
        client = embedder.get_voyage_client()
        spy = MagicMock(wraps=client.embed)
        client.embed = spy  # type: ignore[method-assign]
        try:
            out = embedder.embed_batch(texts)
        finally:
            # Restore — lru_cache shares the singleton across tests.
            client.embed = client.__class__.embed.__get__(client)  # type: ignore[method-assign]

    assert len(out) == 100
    # 100 / 32 = ceil(3.125) = 4
    assert spy.call_count == 4


# ─── Output dim ─────────────────────────────────────────────────────────


def test_embed_batch_uses_configured_embedding_dim(monkeypatch):
    """Override `rag.embedding_dim` via settings.config_yaml; the batch
    embedder should request that dim AND verify it on the way back.

    The embedder reads `settings.rag_defaults` (a property of its
    module-level `settings` import). To override that we mutate the
    SAME object the module sees — which we reach via the embedder
    module's `settings` attribute, not via a fresh `from agentforge.config
    import settings` (the conftest autouse fixture reloads config
    between tests, so the names diverge).
    """
    embedder_settings = embedder.settings
    new_yaml = dict(embedder_settings.config_yaml)
    new_yaml["rag"] = {**new_yaml.get("rag", {}), "embedding_dim": 256}
    original_yaml = embedder_settings.config_yaml
    embedder_settings.__dict__["config_yaml"] = new_yaml
    try:
        out = embedder.embed_batch(["hi"])
        assert len(out) == 1
        assert len(out[0]) == 256
    finally:
        embedder_settings.__dict__["config_yaml"] = original_yaml


def test_embed_batch_input_type_query_is_passed_through():
    """`input_type='query'` is accepted (and used by `embed_one` default)."""
    out_doc = embedder.embed_batch(["question"], input_type="document")
    out_q = embedder.embed_batch(["question"], input_type="query")
    # The mock embedder doesn't distinguish — but the call itself must
    # succeed; same-text → same-vector regardless of input_type.
    assert len(out_doc) == len(out_q) == 1
    assert len(out_doc[0]) == 512


# ─── embed_one ──────────────────────────────────────────────────────────


def test_embed_one_returns_single_vector():
    v = embedder.embed_one("a single query")
    assert isinstance(v, list)
    assert len(v) == 512


# ─── Error conditions (count / dim mismatches) ──────────────────────────


class _BadClient:
    """Client that returns the wrong number of embeddings."""

    def embed(self, *, texts, model, input_type, output_dimension, **kw):  # noqa: ARG002
        ret = MagicMock()
        ret.embeddings = [[0.1] * output_dimension]  # 1 vector for any-N inputs
        return ret


class _WrongDimClient:
    """Client whose embeddings have a different dim than requested."""

    def embed(self, *, texts, model, input_type, output_dimension, **kw):  # noqa: ARG002
        ret = MagicMock()
        ret.embeddings = [[0.1] * (output_dimension + 1) for _ in texts]
        return ret


def test_embed_batch_count_mismatch_raises(monkeypatch):
    monkeypatch.setattr(embedder, "get_voyage_client", lambda: _BadClient())
    with pytest.raises(RuntimeError, match="vectors for"):
        embedder.embed_batch(["a", "b"])


def test_embed_batch_dim_mismatch_raises(monkeypatch):
    monkeypatch.setattr(embedder, "get_voyage_client", lambda: _WrongDimClient())
    with pytest.raises(RuntimeError, match="dim="):
        embedder.embed_batch(["one"])

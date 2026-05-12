"""Unit tests for `agentforge.mocks.mock_voyage.MockVoyageClient`.

Acceptance: deterministic embeddings; L2-normalized 512-dim by default;
same text → identical vector; different text → different vector.
"""

from __future__ import annotations

import math

from voyageai.object.embeddings import EmbeddingsObject

from agentforge.mocks import get_mock_voyage_client
from agentforge.mocks.mock_voyage import DEFAULT_EMBEDDING_DIM, MockVoyageClient


def _l2_norm(v: list[float]) -> float:
    return math.sqrt(sum(x * x for x in v))


def test_embed_returns_embeddings_object():
    client = MockVoyageClient()
    out = client.embed(["hello world"])
    assert isinstance(out, EmbeddingsObject)
    assert isinstance(out.embeddings, list)
    assert len(out.embeddings) == 1


def test_embedding_default_dim_is_512():
    client = MockVoyageClient()
    out = client.embed(["a"])
    assert len(out.embeddings[0]) == DEFAULT_EMBEDDING_DIM == 512


def test_embedding_l2_normalized():
    client = MockVoyageClient()
    out = client.embed(["unit-norm check"])
    norm = _l2_norm(out.embeddings[0])
    assert math.isclose(norm, 1.0, rel_tol=1e-9, abs_tol=1e-9)


def test_same_input_same_output_bytewise():
    client_a = MockVoyageClient()
    client_b = MockVoyageClient()
    text = "deterministic-input-string"
    v1 = client_a.embed([text]).embeddings[0]
    v2 = client_b.embed([text]).embeddings[0]
    # Both vectors should be element-wise identical, not just close.
    assert v1 == v2


def test_different_inputs_yield_different_vectors():
    client = MockVoyageClient()
    a = client.embed(["text-a"]).embeddings[0]
    b = client.embed(["text-b"]).embeddings[0]
    assert a != b
    # And measurably so — at least one component differs by > 1e-6.
    assert any(abs(x - y) > 1e-6 for x, y in zip(a, b))


def test_batch_input_returns_one_vector_per_text():
    client = MockVoyageClient()
    texts = ["alpha", "beta", "gamma", "delta"]
    out = client.embed(texts)
    assert len(out.embeddings) == len(texts)
    for v in out.embeddings:
        assert len(v) == DEFAULT_EMBEDDING_DIM


def test_output_dimension_override_respected():
    client = MockVoyageClient()
    out = client.embed(["x"], output_dimension=256)
    assert len(out.embeddings[0]) == 256
    assert math.isclose(_l2_norm(out.embeddings[0]), 1.0, abs_tol=1e-9)


def test_total_tokens_populated():
    client = MockVoyageClient()
    out = client.embed(["abcdefgh" * 10])  # 80 chars → ~20 "tokens"
    assert out.total_tokens > 0


def test_factory_returns_mock_voyage():
    assert isinstance(get_mock_voyage_client(), MockVoyageClient)


def test_constructor_accepts_real_sdk_kwargs():
    """Boundary parity: must accept api_key/max_retries/timeout."""
    client = MockVoyageClient(api_key="x", max_retries=3, timeout=30.0)
    assert client is not None


def test_extra_kwargs_silently_accepted():
    """All non-required SDK kwargs (model, input_type, truncation, dtype) must
    be tolerated."""
    client = MockVoyageClient()
    out = client.embed(
        ["sig-parity"],
        model="voyage-3",
        input_type="document",
        truncation=True,
        output_dtype="float",
    )
    assert len(out.embeddings) == 1

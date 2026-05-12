"""Unit tests for `agentforge.mocks.mock_cohere.MockCohereClient`.

Acceptance: identity rerank preserves order; relevance_score schedule is
monotone-decreasing; top_n respected; both `str` and `{"text": ...}`
document shapes accepted.
"""

from __future__ import annotations

from cohere.types import RerankResponse

from agentforge.mocks import get_mock_cohere_client
from agentforge.mocks.mock_cohere import MockCohereClient


def test_rerank_preserves_input_order():
    client = MockCohereClient()
    docs = ["doc-A", "doc-B", "doc-C", "doc-D"]
    resp = client.rerank(query="anything", documents=docs)
    assert isinstance(resp, RerankResponse)
    # Indices should be 0,1,2,3 in order — identity reorder.
    assert [r.index for r in resp.results] == [0, 1, 2, 3]
    # And the per-position document text should match the input.
    for i, r in enumerate(resp.results):
        assert r.document.text == docs[i]


def test_relevance_score_monotone_decreasing_and_capped_at_one():
    client = MockCohereClient()
    docs = [f"doc-{i}" for i in range(5)]
    resp = client.rerank(query="q", documents=docs)
    scores = [r.relevance_score for r in resp.results]
    # First one is 1.0
    assert scores[0] == 1.0
    # Strictly monotone decreasing
    for a, b in zip(scores, scores[1:]):
        assert a > b, f"scores must be strictly decreasing; got {scores}"


def test_top_n_respected():
    client = MockCohereClient()
    docs = [f"doc-{i}" for i in range(10)]
    resp = client.rerank(query="q", documents=docs, top_n=3)
    assert len(resp.results) == 3
    # Indices remain 0..2 (identity ordering)
    assert [r.index for r in resp.results] == [0, 1, 2]


def test_top_n_larger_than_docs_caps_at_doc_count():
    client = MockCohereClient()
    docs = ["only-one"]
    resp = client.rerank(query="q", documents=docs, top_n=100)
    assert len(resp.results) == 1


def test_accepts_str_documents():
    client = MockCohereClient()
    resp = client.rerank(query="q", documents=["a", "b"])
    assert resp.results[0].document.text == "a"
    assert resp.results[1].document.text == "b"


def test_accepts_dict_documents():
    """Cohere accepts `[{"text": "..."}]` shape too."""
    client = MockCohereClient()
    resp = client.rerank(
        query="q",
        documents=[{"text": "first"}, {"text": "second"}],
    )
    assert resp.results[0].document.text == "first"
    assert resp.results[1].document.text == "second"


def test_accepts_mixed_shapes():
    client = MockCohereClient()
    resp = client.rerank(
        query="q",
        documents=["plain-string", {"text": "dict-shape"}],
    )
    assert resp.results[0].document.text == "plain-string"
    assert resp.results[1].document.text == "dict-shape"


def test_return_documents_false_omits_documents():
    client = MockCohereClient()
    resp = client.rerank(
        query="q",
        documents=["a", "b"],
        return_documents=False,
    )
    # Indices and scores still present — only documents elided.
    assert len(resp.results) == 2
    assert resp.results[0].document is None


def test_response_has_id_and_meta_fields():
    client = MockCohereClient()
    resp = client.rerank(query="q", documents=["x"])
    assert resp.id.startswith("rerank-mock-")
    # meta is None per the mock's contract, but the field exists.
    assert hasattr(resp, "meta")


def test_factory_returns_mock_cohere():
    assert isinstance(get_mock_cohere_client(), MockCohereClient)


def test_constructor_accepts_real_sdk_kwargs():
    client = MockCohereClient(api_key="x", timeout=30.0)
    assert client is not None


def test_repeated_call_deterministic():
    client = MockCohereClient()
    docs = ["a", "b", "c"]
    r1 = client.rerank(query="q", documents=docs)
    r2 = client.rerank(query="q", documents=docs)
    s1 = [(r.index, r.relevance_score, r.document.text) for r in r1.results]
    s2 = [(r.index, r.relevance_score, r.document.text) for r in r2.results]
    assert s1 == s2

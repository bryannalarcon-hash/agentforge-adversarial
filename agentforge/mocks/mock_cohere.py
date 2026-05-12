"""Identity-rerank mock for Cohere.

API surface:
    client.rerank(model=..., query=..., documents=[...], top_n=...)
        -> cohere.types.RerankResponse

Behavior: preserves input order, assigns relevance_score=1.0 to the
first document, 0.99 to the second, descending in 0.01 steps. Returns
top_n results.

Why identity-rerank: tests want a *predictable* reordering policy so
they can assert deterministic top-k. A real Cohere call would actually
re-rank, but for mock use we want "what came in is what comes out" so
upstream RAG logic is the variable under test, not the rerank.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from cohere.types import (
    RerankResponse,
    RerankResponseResultsItem,
    RerankResponseResultsItemDocument,
)

SDK_SURFACE: dict[str, list[str]] = {
    "rerank": [
        "model",
        "query",
        "documents",
        "top_n",
        "rank_fields",
        "return_documents",
        "max_chunks_per_doc",
    ],
}


def _coerce_to_text(doc: Any) -> str:
    """Cohere accepts both raw strings and {'text': ...} dicts.

    Real-world callers pass either; we accept both shapes and emit the
    `RerankResponseResultsItemDocument(text=...)` Pydantic model.
    """
    if isinstance(doc, str):
        return doc
    if isinstance(doc, dict) and "text" in doc:
        return str(doc["text"])
    # Pydantic-style object: try .text attribute
    text_attr = getattr(doc, "text", None)
    if text_attr is not None:
        return str(text_attr)
    return str(doc)


class MockCohereClient:
    """Drop-in for `cohere.Client`. ClientV2 callers also work — same shape."""

    def __init__(
        self,
        api_key: str | None = None,  # noqa: ARG002
        timeout: float | None = None,  # noqa: ARG002
        **_extra: Any,
    ) -> None:
        # Identity rerank needs no state. Constructor is here for shape
        # parity only.
        pass

    def rerank(
        self,
        *,
        query: str,  # noqa: ARG002 — included for parity, ignored
        documents: Sequence[Any],
        model: str | None = None,  # noqa: ARG002
        top_n: int | None = None,
        rank_fields: list[str] | None = None,  # noqa: ARG002
        return_documents: bool | None = None,
        max_chunks_per_doc: int | None = None,  # noqa: ARG002
        **_extra: Any,
    ) -> RerankResponse:
        n = top_n if top_n is not None else len(documents)
        n = min(n, len(documents))
        results: list[RerankResponseResultsItem] = []
        for i in range(n):
            score = max(0.0, 1.0 - (i * 0.01))
            kwargs: dict[str, Any] = {"index": i, "relevance_score": score}
            # Only emit `document` if the caller asked for it (or if they
            # didn't specify, default to including — matches real SDK
            # default behavior).
            if return_documents is not False:
                kwargs["document"] = RerankResponseResultsItemDocument(
                    text=_coerce_to_text(documents[i])
                )
            results.append(RerankResponseResultsItem(**kwargs))
        return RerankResponse(
            id=f"rerank-mock-{uuid.uuid4().hex[:12]}",
            results=results,
            meta=None,
        )

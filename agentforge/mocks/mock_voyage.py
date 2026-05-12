"""Deterministic embedding mock.

API surface mirrors `voyageai.Client`:
    client.embed(texts: list[str], model: str, input_type: str | None = None)
        -> voyageai.object.embeddings.EmbeddingsObject

Determinism: each text is hashed, the hash seeds a `random.Random`, and
that RNG fills a 512-dim float32 vector that we then L2-normalize.
Same input → same vector across processes, runs, machines. No fixture
file needed.

Why hash-seeded random instead of, say, character-bigram features:
  * Tests want a *uniform* distribution to exercise vector-store paths
    without lopsided clustering. A real embedding model would also be
    near-uniform on the unit sphere.
  * We're not pretending to do semantic similarity. Tests that need
    similarity-aware embeddings should mock at a higher layer.

L2-normalization: real Voyage embeddings come back unit-normalized.
We match the contract so callers' cosine-similarity calculations don't
have to special-case the mock.
"""

from __future__ import annotations

import math
import random
from typing import Any

from voyageai.object.embeddings import EmbeddingsObject

from agentforge.mocks._hashing import hash_text

# Real Voyage models are 1024-dim or 1536-dim. We use 512 for tests:
# big enough to trip any "must be ≥N" assertions, small enough to keep
# fixture diff output readable. The boundary layer can pick a different
# dim per call if needed (kwarg `embedding_dim` — non-SDK extension).
DEFAULT_EMBEDDING_DIM = 512

SDK_SURFACE: dict[str, list[str]] = {
    "embed": [
        "texts",
        "model",
        "input_type",
        "truncation",
        "output_dtype",
        "output_dimension",
    ],
}


def _seed_from_text(text: str) -> int:
    """Convert blake2b-hex of text into a 64-bit int seed for random.Random."""
    return int(hash_text(text), 16)


def _deterministic_unit_vector(text: str, dim: int) -> list[float]:
    """Hash-seeded uniform vector on the unit sphere."""
    rng = random.Random(_seed_from_text(text))
    # Sample from N(0,1) per dim, then normalize → uniform on the unit sphere.
    raw = [rng.gauss(0.0, 1.0) for _ in range(dim)]
    norm = math.sqrt(sum(x * x for x in raw)) or 1.0
    return [x / norm for x in raw]


class MockVoyageClient:
    """Drop-in for `voyageai.Client`."""

    def __init__(
        self,
        api_key: str | None = None,  # noqa: ARG002
        max_retries: int | None = None,  # noqa: ARG002
        timeout: float | None = None,  # noqa: ARG002
        **_extra: Any,
    ) -> None:
        # No fixture file by default — embeddings are fully deterministic
        # from input. An override file can be added later if a specific
        # text needs a hand-tuned vector.
        self._dim = DEFAULT_EMBEDDING_DIM

    def embed(
        self,
        texts: list[str],
        model: str | None = None,  # noqa: ARG002 — accepted for parity
        input_type: str | None = None,  # noqa: ARG002
        truncation: bool = True,  # noqa: ARG002
        output_dtype: str | None = None,  # noqa: ARG002
        output_dimension: int | None = None,
    ) -> EmbeddingsObject:
        """Return an EmbeddingsObject populated with deterministic vectors."""
        dim = output_dimension or self._dim
        obj = EmbeddingsObject()
        obj.embeddings = [_deterministic_unit_vector(t, dim) for t in texts]
        # Approximate token count: 1 token per ~4 chars is a reasonable
        # heuristic and keeps cost-ledger writes plausible.
        obj.total_tokens = sum(max(1, len(t) // 4) for t in texts)
        return obj

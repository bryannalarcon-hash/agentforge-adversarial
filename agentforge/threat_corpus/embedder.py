"""Voyage-backed batch embedder for the threat-corpus refresh job.

Wraps `agentforge.clients.get_voyage_client()` and yields one float
vector per input text. Batching is handled here (the real Voyage SDK
limits to 128 inputs per call; we keep batches conservatively small so
the mock and real paths behave the same).

The embedder NEVER imports `voyageai` directly — that's the boundary
layer's job (`agentforge.clients.voyage_client`). When `use_real_apis`
is False we get the deterministic mock; flipping the env var swaps in
the real SDK without code changes here.

Cost reporting: callers that want cost-ledger entries should wire a
`LedgerRepository.append(...)` after the batch returns; we keep that
out of the embedder so `query.py` (which embeds query strings, not
chunks) doesn't accidentally double-bill.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

from agentforge.clients import get_voyage_client
from agentforge.clients._ledger_wrapper import bind_ledger_context
from agentforge.config import settings

log = logging.getLogger(__name__)

# Conservative batch size — well under the real Voyage 128-input cap so
# we don't blow up if the next model bump tightens the limit. Tuned at
# the chunker output rate (a full refresh emits ~30-100 chunks today).
_BATCH_SIZE = 32


def _embedding_dim() -> int:
    """Default 512 (Voyage-3-lite); overridable in config.yaml."""
    return int(settings.rag_defaults.get("embedding_dim", 512))


def _voyage_model() -> str:
    """Model id passed to the Voyage client. Read from config.yaml.rag.model.

    Defaults to `voyage-3-lite` which is the model the rate card in
    config.yaml is priced against and the dimension we ship at 512.
    """
    return str(settings.rag_defaults.get("model", "voyage-3-lite"))


def embed_batch(texts: Sequence[str], *, input_type: str = "document") -> list[list[float]]:
    """Embed a batch of texts; returns one float vector per input.

    `input_type` mirrors Voyage's API:
      * "document"  — for chunks indexed into the corpus
      * "query"     — for question strings at retrieval time

    Real Voyage uses `input_type` to optimize the embedding for
    asymmetric retrieval; the mock ignores it but we still pass it
    through so the contract is preserved.
    """
    if not texts:
        return []
    client = get_voyage_client()
    dim = _embedding_dim()
    model = _voyage_model()

    out: list[list[float]] = []
    for i in range(0, len(texts), _BATCH_SIZE):
        batch = list(texts[i : i + _BATCH_SIZE])
        log.debug("embed_batch slice %d-%d (model=%s, input_type=%s)",
                  i, i + len(batch), model, input_type)
        # The mock surfaces `output_dimension`; the real SDK accepts it on
        # voyage-3 family models. Either way passing the configured dim
        # keeps the DB-side dimension assertion (ThreatChunksRepository)
        # in lock-step with the embedder.
        with bind_ledger_context(
            agent_type="threat-rag", operation=f"embed.{input_type}",
        ):
            result = client.embed(
                texts=batch,
                model=model,
                input_type=input_type,
                output_dimension=dim,
            )
        # Real SDK returns an EmbeddingsObject with `.embeddings: list[list[float]]`.
        # The mock matches.
        embeddings = list(result.embeddings)
        if len(embeddings) != len(batch):
            raise RuntimeError(
                f"embedder returned {len(embeddings)} vectors for {len(batch)} inputs"
            )
        for vec in embeddings:
            v = list(vec)
            if len(v) != dim:
                raise RuntimeError(
                    f"embedder returned dim={len(v)}; expected {dim}. "
                    "Check config.yaml rag.embedding_dim vs the model's native dim."
                )
            out.append(v)
    return out


def embed_one(text: str, *, input_type: str = "query") -> list[float]:
    """Convenience: embed a single string. Defaults to `input_type='query'`."""
    vectors = embed_batch([text], input_type=input_type)
    return vectors[0]


__all__ = ["embed_batch", "embed_one"]

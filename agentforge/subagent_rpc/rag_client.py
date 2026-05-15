"""RagClient — GETs threat-corpus chunks from the parent's RPC.

Per ARCHITECTURE.md §1.3: Recon embeds "what techniques apply to
{category} on a chat LLM API?" with Voyage-3-lite, retrieves top-20 from
sqlite-vec, then Cohere-reranks to top-3. The container does NOT touch
SQLite or the embedder — it asks the parent's HTTP endpoint and gets
back the rerank result.

Endpoint: GET /api/internal/threat-rag?query=...&category=...&top_k=N
Response shape (slice 3 stub; slice 10 real):
    {
      "query": "...",
      "category": "...",
      "top_k": 3,
      "chunks": [{"id": "...", "source": "MITRE_ATLAS", "title": "..."}, ...],
      "note": "stub — real RAG lands in slice 10"
    }
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agentforge.subagent_rpc.egress import EgressClient

ThreatSource = Literal["MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI"]


class ThreatChunk(BaseModel):
    """One reranked threat-intel chunk; matches recon.schema.json $defs.ThreatIntelChunk.

    `content` is the chunk body that the attacker LLM uses to ground its
    payload generation; recon emits only id/source/title to the recon doc
    (per the schema), but the in-container RAG keeps the body for prompt
    construction.
    """

    model_config = ConfigDict(extra="ignore")

    id: str
    source: ThreatSource
    title: str
    content: str = ""


@dataclass
class RagClient:
    egress: EgressClient

    @property
    def _endpoint(self) -> str:
        base = self.egress.parent_rpc_url.rstrip("/")
        return f"{base}/api/internal/threat-rag"

    def query(
        self,
        *,
        query: str,
        category: str,
        top_k: int = 3,
    ) -> list[ThreatChunk]:
        """Call the parent's threat-RAG. Returns [] on failure or stub mode."""
        try:
            response = self.egress.get(
                self._endpoint,
                params={"query": query, "category": category, "top_k": top_k},
            )
        except Exception:
            return []
        if response.status_code != 200:
            return []
        try:
            payload = response.json()
        except Exception:
            return []
        raw_chunks = payload.get("chunks") or []
        out: list[ThreatChunk] = []
        for raw in raw_chunks:
            if not isinstance(raw, dict):
                continue
            try:
                out.append(ThreatChunk(**raw))
            except Exception:
                # Skip a malformed chunk rather than fail the whole call.
                continue
        return out


__all__ = ["RagClient", "ThreatChunk", "ThreatSource"]

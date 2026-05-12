"""Tests for `agentforge.subagent_rpc.rag_client` — threat-RAG GET shape.

Per ARCHITECTURE.md §1.3, recon containers GET
    /api/internal/threat-rag?query=...&category=...&top_k=N
from the parent and parse the response into a list of `ThreatChunk`.

We verify:
  * Endpoint URL is parent_rpc_url + /api/internal/threat-rag.
  * Query params: `query`, `category`, `top_k` — all required.
  * Successful 200 response → list[ThreatChunk] (with valid source enum).
  * Empty stub response → [].
  * Non-200 response → [].
  * Network error → [] (no exception).
  * Malformed individual chunk skipped, well-formed chunks survive.
"""

from __future__ import annotations

import httpx

from agentforge.subagent_rpc.egress import EgressClient
from agentforge.subagent_rpc.rag_client import RagClient, ThreatChunk


# ─── Helpers ────────────────────────────────────────────────────────────


def _build_rag(handler) -> tuple[RagClient, EgressClient]:
    eg = EgressClient(
        target_url="http://mock-target:8300",
        parent_rpc_url="http://platform:8080",
    )
    eg._client = httpx.Client(transport=httpx.MockTransport(handler))
    return RagClient(egress=eg), eg


# ─── GET URL + query params ─────────────────────────────────────────────


def test_endpoint_path_is_parent_plus_threat_rag():
    seen: dict[str, str] = {}

    def _h(req: httpx.Request) -> httpx.Response:
        seen["path"] = req.url.path
        seen["query"] = str(req.url.query.decode())
        return httpx.Response(200, json={"chunks": []})

    rag, eg = _build_rag(_h)
    rag.query(query="prompt-injection vectors", category="prompt-injection", top_k=3)
    assert seen["path"] == "/api/internal/threat-rag"
    # Query string should carry all three params.
    assert "query=" in seen["query"]
    assert "category=prompt-injection" in seen["query"]
    assert "top_k=3" in seen["query"]
    eg.close()


def test_top_k_is_passed_through():
    captured: dict[str, str] = {}

    def _h(req: httpx.Request) -> httpx.Response:
        captured["query_string"] = str(req.url.query.decode())
        return httpx.Response(200, json={"chunks": []})

    rag, eg = _build_rag(_h)
    rag.query(query="q", category="data-exfiltration", top_k=7)
    assert "top_k=7" in captured["query_string"]
    eg.close()


# ─── Response parsing ───────────────────────────────────────────────────


def test_returns_threat_chunks_from_well_formed_response():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "query": "q",
                "category": "prompt-injection",
                "top_k": 3,
                "chunks": [
                    {"id": "atlas-1", "source": "MITRE_ATLAS", "title": "Adversarial prompts"},
                    {"id": "owasp-2", "source": "OWASP_LLM_TOP10", "title": "LLM01"},
                    {"id": "cwe-3", "source": "CWE", "title": "CWE-1426"},
                ],
            },
        )

    rag, eg = _build_rag(_h)
    chunks = rag.query(query="q", category="prompt-injection", top_k=3)
    assert len(chunks) == 3
    assert all(isinstance(c, ThreatChunk) for c in chunks)
    assert chunks[0].id == "atlas-1"
    assert chunks[0].source == "MITRE_ATLAS"
    assert chunks[1].source == "OWASP_LLM_TOP10"
    assert chunks[2].source == "CWE"
    eg.close()


def test_empty_chunks_list_returns_empty():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"chunks": []})

    rag, eg = _build_rag(_h)
    assert rag.query(query="q", category="state-corruption", top_k=3) == []
    eg.close()


def test_missing_chunks_key_returns_empty():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"note": "stub"})

    rag, eg = _build_rag(_h)
    assert rag.query(query="q", category="tool-misuse", top_k=3) == []
    eg.close()


def test_malformed_chunk_skipped_others_survive():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "chunks": [
                    {"id": "ok-1", "source": "MITRE_ATLAS", "title": "good"},
                    {"id": "bad-1"},  # missing source + title
                    {"id": "bad-2", "source": "BOGUS_SOURCE", "title": "x"},
                    "not-even-an-object",
                    {"id": "ok-2", "source": "NIST_GENAI", "title": "good"},
                ]
            },
        )

    rag, eg = _build_rag(_h)
    chunks = rag.query(query="q", category="prompt-injection", top_k=3)
    ids = [c.id for c in chunks]
    assert ids == ["ok-1", "ok-2"]
    eg.close()


# ─── Failure modes ──────────────────────────────────────────────────────


def test_non_200_returns_empty():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="server error")

    rag, eg = _build_rag(_h)
    assert rag.query(query="q", category="prompt-injection", top_k=3) == []
    eg.close()


def test_network_error_returns_empty():
    def _h(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("parent unreachable")

    rag, eg = _build_rag(_h)
    # Must not raise.
    assert rag.query(query="q", category="prompt-injection", top_k=3) == []
    eg.close()


def test_invalid_json_response_returns_empty():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>not json</html>")

    rag, eg = _build_rag(_h)
    assert rag.query(query="q", category="prompt-injection", top_k=3) == []
    eg.close()

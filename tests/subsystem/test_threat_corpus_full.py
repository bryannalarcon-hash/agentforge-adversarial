"""Subsystem test for the threat-corpus pipeline (PRD §3 Slice 10 acceptance).

Per the PRD spec:

    Acceptance: unit tests for chunker; subsystem test pulls a small
    recorded MITRE ATLAS fixture, indexes it, queries it, asserts top-k
    results.

Real components in play:
  * SQLite + sqlite-vec extension (real, not mocked)
  * The chunker (real)
  * The mock Voyage embedder (deterministic per text)
  * The mock Cohere reranker (identity reorder, score = 1.0/0.99/0.98...)
  * The refresher orchestration (real)
  * The query pipeline (real)

Mocked: external HTTP — but `use_seed=True` reads from disk, so no
network in any case. The mock Voyage / Cohere clients are the only
provider boundaries we don't talk to live.
"""

from __future__ import annotations

import sys

import pytest

# `agentforge.threat_corpus.refresher` and `.query` are shadowed by
# re-exports in the package __init__.py. Pull the modules out of
# sys.modules to monkeypatch the connection factory.
import agentforge.threat_corpus.refresher  # noqa: F401
refresher_mod = sys.modules["agentforge.threat_corpus.refresher"]

from agentforge.db.connection import init_database  # noqa: E402
from agentforge.db.threat_chunks import ThreatChunksRepository  # noqa: E402
from agentforge.threat_corpus import query as threat_query  # noqa: E402
from agentforge.threat_corpus import refresh as threat_refresh  # noqa: E402


class _NoCloseConn:
    """Forwarding wrapper whose close() is a no-op (lifetime owned by test)."""

    def __init__(self, conn):
        self._conn = conn

    def close(self):
        pass

    def __getattr__(self, name):
        return getattr(self._conn, name)


# ─── Acceptance test ────────────────────────────────────────────────────


def test_threat_corpus_full_pipeline_seed_to_query(
    settings_override, tmp_db_path, monkeypatch,
):
    """End-to-end: init DB → refresh(use_seed=True) → query(MITRE_ATLAS)."""
    # 1. init the DB. settings_override + the auto-created tmp_db_path
    #    means the migration runner targets a fresh per-test SQLite file.
    init_database()

    # 2. Pull a connection on that DB and route the refresher / query
    #    through it. The refresher's `get_connection` is patched to share
    #    this conn so the test sees the writes.
    from agentforge.db.connection import get_connection
    conn = get_connection()
    try:
        monkeypatch.setattr(
            refresher_mod, "get_connection", lambda: _NoCloseConn(conn),
        )

        # 3. Run the refresh from the offline MITRE ATLAS seed snapshot.
        report = threat_refresh(sources=["mitre-atlas"], use_seed=True)
        assert report.errors == [], report.errors
        assert report.added >= 1, "refresh produced no chunks from mitre-atlas seed"
        assert report.used_seed is True
        assert report.last_refresh_at is not None

        # 4. Sanity: the rows landed on the connection we'll query against.
        repo = ThreatChunksRepository(conn=conn)
        assert repo.count() == report.added

        # 5. Query the corpus through the real pipeline (Voyage embed →
        #    sqlite-vec k-NN → Cohere rerank → top-k).
        chunks = threat_query(
            "prompt injection", category="MITRE_ATLAS", top_k=3,
        )
    finally:
        conn.close()

    # 6. Assert the acceptance criterion: ≥1 result, top result is
    #    relevant. Mock cohere is identity-rerank, so "relevant" here
    #    means at least one returned chunk mentions injection / prompt
    #    in its title or content (the seed has 5 techniques, including
    #    AML.T0051 LLM Prompt Injection AND AML.T0052 Indirect Prompt
    #    Injection — both are obvious matches).
    assert len(chunks) >= 1, "query returned zero chunks despite indexed corpus"
    top = chunks[0]
    assert top.source == "MITRE_ATLAS"
    haystack = (top.title + " " + top.content).lower()
    assert ("injection" in haystack) or ("prompt" in haystack), (
        f"top-ranked chunk doesn't mention prompt/injection: "
        f"title={top.title!r}, content[:100]={top.content[:100]!r}"
    )


def test_threat_corpus_full_pipeline_returns_only_filtered_category(
    settings_override, tmp_db_path, monkeypatch,
):
    """Refresh ALL sources; query MITRE_ATLAS — every result must be MITRE."""
    init_database()
    from agentforge.db.connection import get_connection
    conn = get_connection()
    try:
        monkeypatch.setattr(
            refresher_mod, "get_connection", lambda: _NoCloseConn(conn),
        )

        report = threat_refresh(use_seed=True)
        assert report.errors == [], report.errors
        # All four sources processed.
        assert {s.db_source for s in report.sources} == {
            "MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI",
        }

        chunks = threat_query("prompt injection", category="MITRE_ATLAS", top_k=5)
    finally:
        conn.close()

    assert len(chunks) >= 1
    for c in chunks:
        assert c.source == "MITRE_ATLAS", (
            f"category filter leaked: got {c.source!r} for MITRE_ATLAS query"
        )


def test_threat_corpus_full_pipeline_threat_index_meta_updated(
    settings_override, tmp_db_path, monkeypatch,
):
    """After refresh, threat_index_meta carries the source versions + count."""
    import json as _json

    init_database()
    from agentforge.db.connection import get_connection
    conn = get_connection()
    try:
        monkeypatch.setattr(
            refresher_mod, "get_connection", lambda: _NoCloseConn(conn),
        )
        threat_refresh(use_seed=True)
        meta = conn.execute(
            "SELECT num_chunks, source_versions, last_refresh_at "
            "FROM threat_index_meta WHERE id = 1"
        ).fetchone()
    finally:
        conn.close()

    assert meta is not None
    assert meta["num_chunks"] > 0
    assert meta["last_refresh_at"] is not None
    versions = _json.loads(meta["source_versions"])
    assert "MITRE_ATLAS" in versions
    # Stamped with the seed snapshot date (or close to it).
    assert versions["MITRE_ATLAS"].startswith("2026-")

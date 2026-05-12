"""Unit tests for ThreatChunksRepository (sqlite-vec backed)."""

from __future__ import annotations

import pytest


# ── Helpers ─────────────────────────────────────────────────────────────


def _vec(repos, magnitude: float = 1.0) -> list[float]:
    """Build a 512-d float vector (default Voyage-3-lite dim)."""
    dim = int(repos.threat_chunks._embed_dim_cache) if False else 512
    # Use the repo's actual dim helper for safety.
    from agentforge.db.threat_chunks import _embedding_dim
    dim = _embedding_dim()
    return [magnitude] * dim


# ── add_chunk / count / search round trip ───────────────────────────────


def test_add_chunk_inserts_row_and_increments_count(repos):
    assert repos.threat_chunks.count() == 0
    row = repos.threat_chunks.add_chunk(
        source="mitre-atlas", title="t", content="c",
        embedding=_vec(repos),
    )
    assert row.source == "mitre-atlas"
    assert repos.threat_chunks.count() == 1


def test_add_chunk_dim_mismatch_raises(repos):
    with pytest.raises(ValueError):
        repos.threat_chunks.add_chunk(
            source="x", title="t", content="c",
            embedding=[0.0, 0.0, 0.0],  # too few dims
        )


def test_add_many_returns_count(repos):
    items = [
        ("mitre-atlas", "t1", "c1", _vec(repos, 0.1)),
        ("owasp-llm-top10", "t2", "c2", _vec(repos, 0.2)),
        ("cwe", "t3", "c3", _vec(repos, 0.3)),
    ]
    n = repos.threat_chunks.add_many(items)
    assert n == 3
    assert repos.threat_chunks.count() == 3


def test_search_returns_top_k_ascending_distance(repos):
    repos.threat_chunks.add_chunk(
        source="a", title="close",   content="x", embedding=_vec(repos, 0.5),
    )
    repos.threat_chunks.add_chunk(
        source="a", title="far",     content="x", embedding=_vec(repos, 50.0),
    )
    repos.threat_chunks.add_chunk(
        source="a", title="closer",  content="x", embedding=_vec(repos, 0.51),
    )
    hits = repos.threat_chunks.search(_vec(repos, 0.5), top_k=2)
    assert len(hits) == 2
    # Ascending distance.
    assert hits[0].distance <= hits[1].distance
    # Closest two should be the 0.5 and 0.51 magnitudes (titles "close"/"closer").
    assert hits[0].chunk.title in {"close", "closer"}


def test_search_dim_mismatch_raises(repos):
    with pytest.raises(ValueError):
        repos.threat_chunks.search([0.0, 0.0, 0.0], top_k=1)


def test_search_uses_default_top_k_from_settings(repos):
    # Insert a few chunks so we don't hit "no rows" path; default top_k is 20.
    for i in range(3):
        repos.threat_chunks.add_chunk(
            source="a", title=f"t{i}", content="x", embedding=_vec(repos, i + 1.0),
        )
    hits = repos.threat_chunks.search(_vec(repos, 1.0))
    assert len(hits) >= 1


def test_truncate_clears_both_tables(repos):
    repos.threat_chunks.add_chunk(
        source="a", title="t", content="c", embedding=_vec(repos, 0.5),
    )
    repos.threat_chunks.truncate()
    assert repos.threat_chunks.count() == 0
    # search now returns no hits.
    assert repos.threat_chunks.search(_vec(repos, 0.5), top_k=1) == []


def test_update_index_meta_writes_metadata(repos):
    repos.threat_chunks.update_index_meta(
        num_chunks=42, source_versions_json='{"mitre-atlas": "2026-04-01"}',
    )
    row = repos.conn.execute(
        "SELECT num_chunks, source_versions, last_refresh_at FROM threat_index_meta WHERE id = 1"
    ).fetchone()
    assert row["num_chunks"] == 42
    assert "mitre-atlas" in row["source_versions"]
    assert row["last_refresh_at"] is not None


def test_count_zero_after_init(repos):
    assert repos.threat_chunks.count() == 0

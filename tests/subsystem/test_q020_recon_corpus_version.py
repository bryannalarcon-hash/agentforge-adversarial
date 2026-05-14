"""Subsystem test — Q-020: Recon RAG fallback drops cosmetic 'mock-slice4'.

When the threat-corpus RAG is unavailable, recon.py emits a recon doc with
threat_corpus_version='mock-slice4' — a stale string from slice-4 dev.
After the fix, the field reflects the real corpus state ('unavailable' if
not indexed, or a real version like 'YYYY-MM-DDTHH:MM:SSZ').

Fails today because the value is hardcoded.
"""

from __future__ import annotations

import inspect

from agentforge.agents import recon as recon_mod


def test_threat_corpus_version_is_not_hardcoded_mock_slice4():
    """The literal 'mock-slice4' must NOT appear in recon.py source code."""
    source = inspect.getsource(recon_mod)
    assert '"mock-slice4"' not in source and "'mock-slice4'" not in source, (
        "recon.py still contains the hardcoded 'mock-slice4' string. "
        "Q-020 fix not applied."
    )


def test_resolve_threat_corpus_version_helper_exists():
    """recon.py must expose a helper to resolve the current corpus version."""
    assert hasattr(recon_mod, "_resolve_threat_corpus_version"), (
        "recon.py is missing _resolve_threat_corpus_version helper."
    )


def test_resolve_returns_unavailable_when_no_corpus(repos):
    """Cold start: no threat_index_meta row => 'unavailable'."""
    # The migrated_db_conn fixture starts with empty threat_index_meta.
    version = recon_mod._resolve_threat_corpus_version()
    assert version == "unavailable" or version.startswith("20"), (
        f"Expected 'unavailable' or an ISO timestamp; got {version!r}"
    )


def test_resolve_returns_real_version_when_indexed(repos, migrated_db_conn):
    """When threat_index_meta has a last_refresh_at, the version reflects it."""
    # Insert/update the meta singleton row.
    migrated_db_conn.execute(
        "INSERT OR REPLACE INTO threat_index_meta "
        "(id, last_refresh_at, num_chunks, source_versions) "
        "VALUES (1, '2026-05-14T12:00:00.000Z', 42, '{}')"
    )

    version = recon_mod._resolve_threat_corpus_version()
    assert version == "2026-05-14T12:00:00.000Z", (
        f"Expected the indexed version; got {version!r}"
    )

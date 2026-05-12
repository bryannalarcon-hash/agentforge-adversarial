"""Unit tests for `agentforge.threat_corpus.refresher`.

Coverage targets:
  * `refresh(use_seed=True)` reads the seed snapshot, chunks, embeds, writes
    rows into threat_chunks, and updates threat_index_meta.
  * Per-source error doesn't kill the whole job — surviving sources still
    land; the bad source shows up in `report.errors`.
  * `refresh(use_seed=False)` writes the `.first-refresh-done` marker.
  * Empty seed file → source skipped, marker NOT written, index unchanged.
  * `RefreshReport.to_json()` shape matches the admin-endpoint contract.
"""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock

import pytest

# `agentforge.threat_corpus.refresher` is shadowed by `refresh` re-export
# in agentforge.threat_corpus.__init__.py. Pull through sys.modules.
import agentforge.threat_corpus.refresher  # noqa: F401
refresher_mod = sys.modules["agentforge.threat_corpus.refresher"]

from agentforge.db.threat_chunks import ThreatChunksRepository  # noqa: E402
from agentforge.threat_corpus.refresher import (  # noqa: E402
    RefreshReport,
    SourceRefreshResult,
    first_refresh_done,
    refresh,
)
from agentforge.threat_corpus.sources import SOURCES, SourceConfig  # noqa: E402


class _NoCloseConn:
    """Sqlite-conn wrapper whose `close()` is a no-op.

    The refresher closes the conn in its `finally`; the per-test fixture
    owns the underlying conn lifetime, so we wrap to intercept that one
    call while letting every other attribute pass through unchanged.
    """

    def __init__(self, conn):
        self._conn = conn

    def close(self):  # noqa: D401 — intercept
        pass

    def __getattr__(self, name):
        return getattr(self._conn, name)


# ─── RefreshReport.to_json shape ────────────────────────────────────────


def test_refresh_report_to_json_shape_default():
    rep = RefreshReport()
    out = rep.to_json()
    for k in ("added", "updated", "skipped", "errors", "used_seed",
              "last_refresh_at", "sources"):
        assert k in out
    assert out["added"] == 0
    assert out["sources"] == []
    assert out["errors"] == []
    assert out["used_seed"] is True


def test_refresh_report_to_json_includes_per_source_records():
    rep = RefreshReport(
        added=3, used_seed=True,
        sources=[
            SourceRefreshResult(
                name="mitre-atlas", db_source="MITRE_ATLAS",
                status="ok", chunks=3, version="2026-04-01",
            ),
        ],
    )
    out = rep.to_json()
    assert out["sources"][0]["name"] == "mitre-atlas"
    assert out["sources"][0]["chunks"] == 3
    assert out["sources"][0]["status"] == "ok"


# ─── refresh(use_seed=True) — happy path ────────────────────────────────


def test_refresh_use_seed_indexes_chunks_and_updates_meta(
    repos, monkeypatch,
):
    """Full seed-mode refresh: 4 source files → chunked → embedded → DB."""
    # Wire the refresher to write into the per-test DB by patching its
    # connection factory.
    # Wrap the conn so refresher.refresh()'s `conn.close()` in its finally
    # block doesn't kill the per-test fixture connection. The wrapper
    # forwards every call to the real conn.
    monkeypatch.setattr(refresher_mod, "get_connection", lambda: _NoCloseConn(repos.conn))

    report = refresh(use_seed=True)

    assert isinstance(report, RefreshReport)
    assert report.used_seed is True
    # All 4 sources successfully processed.
    assert len(report.sources) == 4
    statuses = {s.name: s.status for s in report.sources}
    assert all(v == "ok" for v in statuses.values()), statuses
    # At least the MITRE 5 + OWASP 10 + CWE 6 + NIST sections — comfortably > 10.
    assert report.added > 10, report.added
    assert report.errors == []
    assert report.last_refresh_at is not None

    # The repo should report the same count.
    repo = ThreatChunksRepository(conn=repos.conn)
    assert repo.count() == report.added

    # threat_index_meta updated.
    meta = repos.conn.execute(
        "SELECT num_chunks, source_versions, last_refresh_at "
        "FROM threat_index_meta WHERE id = 1"
    ).fetchone()
    assert meta["num_chunks"] == report.added
    versions = json.loads(meta["source_versions"])
    # All four db_source enum values represented.
    assert set(versions.keys()) == {
        "MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI",
    }


def test_refresh_use_seed_subset_only_indexes_requested(
    repos, monkeypatch,
):
    """Pass `sources=[name]` → only that source is fetched and chunked."""
    monkeypatch.setattr(
        refresher_mod, "get_connection", lambda: _NoCloseConn(repos.conn),
    )

    report = refresh(sources=["mitre-atlas"], use_seed=True)
    assert len(report.sources) == 1
    assert report.sources[0].name == "mitre-atlas"
    assert report.sources[0].db_source == "MITRE_ATLAS"
    assert report.added >= 1


# ─── refresh(use_seed=False) writes the marker ─────────────────────────


def test_refresh_no_seed_writes_first_refresh_marker(
    repos, monkeypatch, tmp_path,
):
    """When use_seed=False and the live fetch succeeds, the
    `.first-refresh-done` marker should be written.
    """
    # Redirect the marker file to a temp location to avoid touching repo state.
    marker_path = tmp_path / ".first-refresh-done"
    monkeypatch.setattr(refresher_mod, "FIRST_REFRESH_MARKER", marker_path)

    # Stub fetch_live to return a tiny MITRE-shaped payload (no real network).
    def fake_fetch_live(src, *, timeout_s=30.0):  # noqa: ARG001
        return json.dumps({
            "techniques": [
                {"id": "AML.T0001", "name": "stub", "tactic": "x",
                 "description": "y", "mitigations": []},
            ]
        })
    monkeypatch.setattr(refresher_mod, "fetch_live", fake_fetch_live)

    # Wire DB.
    monkeypatch.setattr(
        refresher_mod, "get_connection", lambda: _NoCloseConn(repos.conn),
    )

    report = refresh(sources=["mitre-atlas"], use_seed=False)

    assert report.used_seed is False
    assert report.errors == []
    assert report.added >= 1
    # Marker file written.
    assert marker_path.is_file()
    body = marker_path.read_text()
    assert "first non-seed refresh" in body
    assert "mitre-atlas" in body


def test_first_refresh_done_helper_reads_marker(monkeypatch, tmp_path):
    marker = tmp_path / "marker"
    monkeypatch.setattr(refresher_mod, "FIRST_REFRESH_MARKER", marker)
    assert first_refresh_done() is False
    marker.write_text("ok")
    assert first_refresh_done() is True


# ─── Per-source error → not fatal ──────────────────────────────────────


def test_refresh_continues_when_one_source_fails(repos, monkeypatch):
    """fetch_seed raising for one source must NOT block the rest of the job."""
    from agentforge.threat_corpus.fetcher import FetchError

    real_fetch_seed = refresher_mod.fetch_seed

    def flaky_fetch(src):
        if src.name == "owasp-llm-top10":
            raise FetchError("simulated outage")
        return real_fetch_seed(src)

    monkeypatch.setattr(refresher_mod, "fetch_seed", flaky_fetch)
    monkeypatch.setattr(
        refresher_mod, "get_connection", lambda: _NoCloseConn(repos.conn),
    )

    report = refresh(use_seed=True)

    statuses = {s.name: s.status for s in report.sources}
    assert statuses["owasp-llm-top10"] == "error"
    # Other three still landed.
    for n in ("mitre-atlas", "cwe-1000", "nist-ai-600-1"):
        assert statuses[n] == "ok"
    # Error is surfaced in the errors list.
    assert any("owasp-llm-top10" in e for e in report.errors)
    # Rows still indexed.
    assert report.added > 0


def test_refresh_zero_chunks_leaves_index_intact(repos, monkeypatch):
    """If every source returns 0 chunks, the existing index is NOT wiped."""
    # Pre-seed one chunk so we can verify it survives.
    repo = ThreatChunksRepository(conn=repos.conn)
    repo.add_chunk(
        source="MITRE_ATLAS", title="pre", content="existing",
        embedding=[0.1] * 512,
    )
    pre_count = repo.count()
    assert pre_count == 1

    # Fetch returns empty JSON for everything → chunkers emit zero chunks.
    monkeypatch.setattr(
        refresher_mod, "fetch_seed",
        lambda src: ('{"techniques": []}' if src.fmt == "json-mitre"
                     else '{"entries": []}' if src.fmt == "json-cwe"
                     else ""),
    )
    monkeypatch.setattr(
        refresher_mod, "get_connection", lambda: _NoCloseConn(repos.conn),
    )

    report = refresh(use_seed=True)
    assert report.added == 0
    # All four sources marked ok-but-empty (skipped count incremented).
    assert report.skipped == 4
    # Pre-existing chunk still there (no truncate).
    assert repo.count() == pre_count


# ─── No-marker path on use_seed=True ───────────────────────────────────


def test_refresh_use_seed_does_not_write_marker(repos, monkeypatch, tmp_path):
    marker = tmp_path / "marker"
    monkeypatch.setattr(refresher_mod, "FIRST_REFRESH_MARKER", marker)
    monkeypatch.setattr(
        refresher_mod, "get_connection", lambda: _NoCloseConn(repos.conn),
    )

    refresh(sources=["mitre-atlas"], use_seed=True)
    assert not marker.exists()

"""Subsystem test — Q-023: Recon-draft mode is unreachable.

Today the static edge `recon → recon_approval` skips the documentor's
recon-draft mode entirely. After the fix:
  1. Edge `recon → documentor` exists (instead of `recon → recon_approval`).
  2. Documentor's recon-draft branch routes to recon_approval (not END).
  3. End-to-end: data/recon/<run_id>.md is written before the HITL interrupt.
  4. runs.recon_md_path is populated (Q-001/Q-005 transition() args).

Fails today because:
  - The static edge points at recon_approval.
  - The recon-draft branch ends with goto=END.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from agentforge.db.runs import RunsRepository
from agentforge.graph import build_graph
from agentforge.state import initial_state


@pytest.fixture(autouse=True)
def _force_mock_mode(monkeypatch):
    monkeypatch.setenv("USE_REAL_APIS", "false")
    monkeypatch.setenv("AGENTFORGE_TESTING", "true")
    import agentforge.config as cfg_mod
    import sys
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass
    yield
    cfg_mod.get_settings.cache_clear()


def _seed(repos, run_id: str = "RUN-20260101-0001"):
    if repos.users.get_by_email("q023@example.com") is None:
        repos.users.create(email="q023@example.com")
    uid = repos.users.get_by_email("q023@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q023.local") is None:
        repos.target_versions.add(target_url="http://q023.local", image_tag="q023:1")
    tv = repos.target_versions.get_active("http://q023.local")
    repos.runs.create(run_id=run_id, conversation_id=cid, target_version_id=tv.id)
    repos.runs.transition(run_id, "recon")


def test_static_edge_recon_to_documentor():
    """The graph's static edges must include `recon → documentor` (not recon_approval)."""
    from agentforge.graph import _build_graph_object
    g = _build_graph_object()
    # LangGraph's StateGraph keeps edges as a set of (source, target) tuples.
    edges = set()
    # Try a couple of attribute names — LangGraph internals have changed.
    for attr in ("edges", "_edges"):
        val = getattr(g, attr, None)
        if val is not None:
            for e in val:
                if isinstance(e, tuple) and len(e) >= 2:
                    edges.add((e[0], e[1]))
    assert ("recon", "documentor") in edges, (
        f"Expected static edge ('recon', 'documentor'); got {edges}"
    )
    assert ("recon", "recon_approval") not in edges, (
        f"Stale edge ('recon', 'recon_approval') still present in {edges}"
    )


async def test_recon_doc_written_before_hitl_gate(repos, migrated_db_conn, tmp_path, monkeypatch):
    """After the recon node fires, data/recon/<run_id>.md must exist on disk
    before the HITL interrupt parks the graph."""
    monkeypatch.setenv("RUNTIME_DATA_DIR", str(tmp_path))
    import agentforge.config as cfg_mod
    import sys
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    # Propagate to every loaded agentforge.* module that holds a settings ref.
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass

    run_id = "RUN-20260101-0001"
    _seed(repos, run_id=run_id)

    st = initial_state(hands_off=False)
    st["run_id"] = run_id
    st["status"] = "recon"
    st["approved_scope"] = ["prompt-injection"]
    st["current_run"] = {
        "run_id": run_id,
        "target_url": "http://q023.local",
        "target_version_id": 1,
    }

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q023-thread"}}
        out = await g.ainvoke(st, config=cfg)
        # Graph parks at HITL gate.
        assert out.get("status") == "awaiting-approval"

    md_path = tmp_path / "recon" / f"{run_id}.md"
    assert md_path.exists(), (
        f"Expected recon doc at {md_path}; not written. "
        "Q-023 routing fix not applied."
    )


async def test_runs_recon_md_path_populated(repos, migrated_db_conn, tmp_path, monkeypatch):
    """After recon-draft writes the doc, runs.recon_md_path must be set."""
    monkeypatch.setenv("RUNTIME_DATA_DIR", str(tmp_path))
    import agentforge.config as cfg_mod
    import sys
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    # Propagate to every loaded agentforge.* module that holds a settings ref.
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass

    run_id = "RUN-20260101-0002"
    _seed(repos, run_id=run_id)

    st = initial_state(hands_off=False)
    st["run_id"] = run_id
    st["status"] = "recon"
    st["approved_scope"] = ["prompt-injection"]
    st["current_run"] = {
        "run_id": run_id,
        "target_url": "http://q023.local",
        "target_version_id": 1,
    }

    with build_graph(in_memory=True) as g:
        cfg = {"configurable": {"thread_id": "q023-thread-2"}}
        await g.ainvoke(st, config=cfg)

    row = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert row is not None
    assert row.recon_md_path is not None, (
        f"runs.recon_md_path is NULL for {run_id}; expected the path stamped "
        "by transition(... recon_md_path=...) in Q-023 fix."
    )

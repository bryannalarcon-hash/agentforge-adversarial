"""Subsystem test — Q-028: activity panel is a registry keyed by instance_id.

The activity panel was an accumulating array with a ternary that flipped
between live SSE events and prior activity. After Q-028:

  1. Backend `/api/runs/{run_id}/activity` returns `instance_id` on
     subagent rows so the frontend can key by it.
  2. `ConversationView.tsx` uses a `Map<string, AgentEntry>` (or equivalent)
     keyed by `instance_id`, with `status: 'ongoing' | 'done' | 'error'`.
  3. Rows carry `data-instance-id` and `data-status` attributes so the
     Q-032 Playwright spec can assert on them.
  4. Rendering is sorted newest-first (`finished_at ?? started_at` desc).
  5. CSS color-coding via data-status (Tailwind `text-red-*` / `text-blue-*`).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _seed_run_with_invocations(repos) -> str:
    if repos.users.get_by_email("q028@example.com") is None:
        repos.users.create(email="q028@example.com")
    uid = repos.users.get_by_email("q028@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q028.local") is None:
        repos.target_versions.add(target_url="http://q028.local", image_tag="q028:1")
    tv = repos.target_versions.get_active("http://q028.local")
    run = repos.runs.create(
        run_id="RUN-20260514-0028",
        conversation_id=cid,
        target_version_id=tv.id,
    )
    # Two attacker dispatches for the same category — exactly the case Q-031
    # disambiguates and Q-028 surfaces as two distinct registry rows.
    repos.subagent_invocations.start(
        run_id=run.id, agent_type="attacker", category="prompt-injection",
        container_id="dispatch-attacker-prompt-injection",
        instance_id="attacker-prompt-injection-1",
    )
    repos.subagent_invocations.start(
        run_id=run.id, agent_type="attacker", category="prompt-injection",
        container_id="dispatch-attacker-prompt-injection",
        instance_id="attacker-prompt-injection-2",
    )
    return "RUN-20260514-0028"


def test_activity_api_surfaces_instance_id(client, repos):
    run_id = _seed_run_with_invocations(repos)

    resp = client.get(
        f"/api/runs/{run_id}/activity",
        headers={"X-User-Id": "q028@example.com"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    subagent_rows = [r for r in body["timeline"] if r["kind"] == "subagent"]
    assert len(subagent_rows) == 2, (
        f"expected two subagent rows; got {len(subagent_rows)}"
    )
    instance_ids = [r["instance_id"] for r in subagent_rows]
    assert "attacker-prompt-injection-1" in instance_ids
    assert "attacker-prompt-injection-2" in instance_ids


# ─── Frontend source contract ────────────────────────────────────────────


def _conversation_view_src() -> str:
    return (
        Path(__file__).resolve().parent.parent.parent
        / "frontend" / "components" / "ConversationView.tsx"
    ).read_text()


def test_conversation_view_uses_instance_id_as_key():
    src = _conversation_view_src()
    # The render path should key on instance_id, not array index.
    assert "instance_id" in src, "ConversationView.tsx must consume instance_id"
    # No more `live-${i}` / `past-${i}` index-based keys for the registry.
    assert "data-instance-id" in src, (
        "registry rows must expose data-instance-id for Q-032 selectors"
    )


def test_conversation_view_uses_data_status_attribute():
    src = _conversation_view_src()
    assert 'data-status="ongoing"' in src or 'data-status={' in src, (
        "registry rows must expose data-status so CSS color-coding & "
        "Q-032 selectors work"
    )


def test_conversation_view_has_registry_map_state():
    """The activity state should be a Map (or registry) — not the prior
    array of raw SSE events accumulated in order."""
    src = _conversation_view_src()
    # New code introduces a `useMemo`/`useReducer`/`Map<` reducer.
    assert (
        "new Map" in src
        or "Map<" in src
        or "registry" in src.lower()
    ), "ConversationView must build a per-instance registry"


def test_conversation_view_drops_old_ternary():
    """The old `events.length > 0 ? events.map(...) : priorActivity.map(...)`
    ternary must be gone — registry is the single render path."""
    src = _conversation_view_src()
    assert "priorActivity.length > 0" not in src, (
        "old priorActivity-vs-events ternary should be replaced by registry"
    )

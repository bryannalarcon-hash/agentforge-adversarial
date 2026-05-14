"""Subsystem test — Q-027: conversation page mode toggle + starting message.

The frontend now renders form-only until `messages.length > 0 || activeRunId`,
and the form carries a "Starting message" textarea. After submit, that text
becomes the conversation's first user message and the chat view takes over.

Backend half (testable here):
  1. `StartInvestigationPayload` accepts an optional `starting_message` field.
  2. When `starting_message` is provided, it is persisted to `messages` as
     the user's first message — replacing the auto-generated
     "Investigate <url>..." kickoff text.
  3. When omitted, the auto-generated message continues to fire (back-compat).
  4. The conversation transitions from "form-only" to "chat-mode" because
     `messages` is no longer empty after start-investigation returns.

Frontend rendering (conditional render of form vs ConversationView) is
covered by Q-032's Playwright spec.
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture(autouse=True)
def _noop_graph_task(monkeypatch):
    """Don't actually spawn the graph during these unit-style POSTs."""
    def _noop_create(coro, **kwargs):
        coro.close()
        class _T:
            def cancel(self): pass
            def done(self): return True
            def add_done_callback(self, *a, **kw): pass
        return _T()
    monkeypatch.setattr("asyncio.create_task", _noop_create)


def _seed(repos) -> int:
    if repos.users.get_by_email("q027@example.com") is None:
        repos.users.create(email="q027@example.com")
    uid = repos.users.get_by_email("q027@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q027.local") is None:
        repos.target_versions.add(target_url="http://q027.local", image_tag="q027:1")
    return cid


def test_starting_message_is_persisted_as_user_message(client, repos):
    cid = _seed(repos)
    msg = "Investigate this Co-Pilot for prompt-injection and data-exfiltration."

    resp = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q027@example.com"},
        json={
            "target_url": "http://q027.local",
            "scope": ["prompt-injection"],
            "hands_off": True,
            "starting_message": msg,
        },
    )
    assert resp.status_code == 202, resp.text

    # The user-role message should be the operator's own text — not the
    # auto-generated "Investigate <url>..." default.
    rows = repos.messages.list_for_conversation(cid, limit=20)
    user_messages = [r for r in rows if r.role == "user"]
    assert len(user_messages) >= 1, "no user messages found"
    contents = [m.content for m in user_messages]
    assert msg in contents, (
        f"starting_message not persisted as a user message; got user messages: {contents!r}"
    )


def test_omitting_starting_message_preserves_auto_kickoff(client, repos):
    cid = _seed(repos)

    resp = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q027@example.com"},
        json={
            "target_url": "http://q027.local",
            "scope": ["prompt-injection"],
            "hands_off": True,
            # starting_message intentionally omitted
        },
    )
    assert resp.status_code == 202, resp.text

    rows = repos.messages.list_for_conversation(cid, limit=20)
    user_messages = [r for r in rows if r.role == "user"]
    assert any("Investigate http://q027.local" in m.content for m in user_messages), (
        f"auto-generated kickoff missing; got {[m.content for m in user_messages]!r}"
    )


def test_starting_message_assistant_ack_still_fires(client, repos):
    """The assistant kickoff ack must follow the user message so chat mode
    has both halves of the exchange visible on first load."""
    cid = _seed(repos)

    resp = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q027@example.com"},
        json={
            "target_url": "http://q027.local",
            "scope": ["prompt-injection"],
            "hands_off": True,
            "starting_message": "Look at this thing.",
        },
    )
    assert resp.status_code == 202

    rows = repos.messages.list_for_conversation(cid, limit=20)
    assert any(r.role == "assistant" for r in rows), (
        "supervisor ack message missing after start-investigation"
    )


# ─── Frontend selectors: assert source files declare the testids ────────
#
# Q-032 Playwright spec asserts on `data-testid="start-investigation-form"`
# and `data-testid="conversation-view"`. The first already existed; the
# second must be added by Q-027.


def test_conversation_view_has_testid_selector():
    from pathlib import Path
    src = (
        Path(__file__).resolve().parent.parent.parent
        / "frontend" / "components" / "ConversationView.tsx"
    ).read_text()
    assert 'data-testid="conversation-view"' in src, (
        "ConversationView.tsx must expose data-testid=\"conversation-view\" for Q-032"
    )


def test_conversation_page_has_mode_toggle():
    """The conversation page must conditionally render either the form
    OR the ConversationView — not both at once."""
    from pathlib import Path
    src = (
        Path(__file__).resolve().parent.parent.parent
        / "frontend" / "app" / "conversations" / "[id]" / "page.tsx"
    ).read_text()
    # A condition keyed on the empty-messages / no-active-run state.
    assert "messages.length === 0" in src or "messages.length == 0" in src or "showFormOnly" in src, (
        "conversation page must gate the form on an empty-state check"
    )


def test_starting_message_textarea_present_in_form():
    from pathlib import Path
    src = (
        Path(__file__).resolve().parent.parent.parent
        / "frontend" / "components" / "StartInvestigationForm.tsx"
    ).read_text()
    assert 'name="starting_message"' in src or "starting_message" in src, (
        "StartInvestigationForm.tsx must include a starting_message field"
    )
    assert "textarea" in src.lower(), (
        "starting_message should be a textarea per spec"
    )

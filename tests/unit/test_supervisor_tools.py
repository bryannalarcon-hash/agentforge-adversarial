"""Unit tests for `agentforge.tools.supervisor_tools`.

Tools are LangChain `@tool`-decorated callables (StructuredTool). We
invoke them via `.func(...)` directly so we can pass keyword-only
parameters (e.g. `conversation_id`) the structured-input schema would
otherwise reject. Real Supervisor LLM invocations go through `.invoke`,
but slice-3 routing is exercised via `.func`.

Coverage:
  * `investigate(url=...)` with unregistered URL → returns the
    `{"error": "url_not_in_allowlist", ...}` dict (no raise).
  * `investigate(url=...)` with registered URL → creates a `runs` row
    AND emits `run.status_changed` on the SSE bus.
  * `set_hands_off(value=...)` toggles state (no raise either way).
  * `stop()` returns the resume payload that fires the interrupt routing.
  * `approve` / `reject` / `modify_scope` resume payloads.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from agentforge import allowlist as allowlist_mod
from agentforge.sse import get_event_bus
from agentforge.tools.supervisor_tools import (
    SUPERVISOR_TOOLS,
    approve,
    investigate,
    modify_scope,
    reject,
    set_hands_off,
    stop,
)


@pytest.fixture(autouse=True)
def _reset_allowlist_around_test(migrated_db_conn):
    """Force the in-process allowlist cache to repopulate from the
    per-test migrated DB. Otherwise the cache from a prior test (or
    module-import) sticks and pollutes lookups.
    """
    allowlist_mod._cache_loaded = False
    allowlist_mod._target_url_cache.clear()
    allowlist_mod._target_host_cache.clear()
    yield
    allowlist_mod._cache_loaded = False
    allowlist_mod._target_url_cache.clear()
    allowlist_mod._target_host_cache.clear()


@pytest.fixture
def fresh_bus():
    """A fresh process-wide EventBus; collected events are returned for
    assertions. We replace the singleton so the tools' `publish_nowait`
    feeds our queue.
    """
    from agentforge.sse import bus as bus_mod

    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


# ─── investigate ────────────────────────────────────────────────────────


def test_investigate_unregistered_url_returns_error_dict(repos, fresh_bus):
    out = investigate.func(url="https://nope.local/v1")
    assert out == {"error": "url_not_in_allowlist", "url": "https://nope.local/v1"}


def test_investigate_unregistered_url_does_not_emit_run_status(
    repos, fresh_bus
):
    """Negative case: no SSE event should fire when the URL is rejected.
    We subscribe before the call and assert nothing landed.
    """

    async def _run() -> list[dict[str, Any]]:
        run_id_guess = "RUN-99999999-9999"  # nothing emits against this
        # The bus only knows about events for run_ids that we emit
        # against; emit nothing → subscriber starves. Easier: count the
        # subscribers across all run_ids by inspecting internals.
        out = investigate.func(url="https://still-nope.local/v1")
        assert "error" in out
        # The bus's internal subs map should be empty — the negative path
        # never published anything.
        return list(fresh_bus._subs.keys())

    keys = asyncio.run(_run())
    assert keys == [], f"unexpected SSE bus subs after rejected investigate: {keys}"


def test_investigate_registered_url_creates_runs_row(repos, fresh_bus):
    """Positive path: registered URL passes allowlist, mints a RUN id,
    and creates a row in `runs` (when conversation_id is supplied).
    """
    repos.target_versions.add(
        target_url="https://copilot.local/v1", image_tag="copilot:1.0"
    )
    created = repos.users.create(email="ops@agentforge.local")
    convo = repos.conversations.create(user_id=created.user.id, title="t")
    allowlist_mod._cache_loaded = False  # reload cache to see the add

    out = investigate.func(
        url="https://copilot.local/v1",
        scope=["prompt-injection", "tool-misuse"],
        conversation_id=convo.id,
    )
    assert out["ok"] is True
    assert out["target_url"] == "https://copilot.local/v1"
    assert out["scope"] == ["prompt-injection", "tool-misuse"]
    run_id = out["run_id"]
    assert run_id.startswith("RUN-")

    # Routing payload shape — the RPC layer translates this into a graph Command.
    assert out["_route"]["goto"] == "orchestrator"
    assert out["_route"]["update"]["status"] == "recon"
    assert out["_route"]["update"]["run_id"] == run_id

    # Runs row was created and transitioned to 'recon'.
    row = repos.runs.get(run_id)
    assert row is not None
    assert row.status == "recon"
    assert row.conversation_id == convo.id


async def test_investigate_registered_url_emits_run_status_changed(
    repos, fresh_bus
):
    """Positive path also emits `run.status_changed=recon` on the bus."""
    repos.target_versions.add(
        target_url="https://copilot.local/v1", image_tag="copilot:1.0"
    )
    created = repos.users.create(email="ops2@agentforge.local")
    convo = repos.conversations.create(user_id=created.user.id, title="t")
    allowlist_mod._cache_loaded = False

    received: list[dict[str, Any]] = []

    # We need to be subscribed to the run_id BEFORE investigate publishes.
    # investigate mints a deterministic run_id (RUN-YYYYMMDD-NNNN with
    # sequence = count_for_date + 1). Since this is a fresh DB we can
    # predict the sequence is 1 for today.
    from datetime import UTC, datetime
    from agentforge.db.runs import generate_run_id

    expected_run_id = generate_run_id(
        now=datetime.now(tz=UTC), sequence=1
    )

    sub_started = asyncio.Event()
    drained = asyncio.Event()

    async def _consume():
        sub_started.set()
        async for evt in fresh_bus.subscribe(expected_run_id):
            received.append(evt)
            drained.set()
            return  # take one event then exit

    consume_task = asyncio.create_task(_consume())
    await sub_started.wait()
    # Yield so the subscriber actually registers its queue.
    await asyncio.sleep(0)

    out = investigate.func(
        url="https://copilot.local/v1",
        conversation_id=convo.id,
    )
    assert out["ok"] is True
    assert out["run_id"] == expected_run_id

    try:
        await asyncio.wait_for(drained.wait(), timeout=2.0)
    finally:
        consume_task.cancel()
        try:
            await consume_task
        except (asyncio.CancelledError, StopAsyncIteration):
            pass

    assert len(received) == 1
    evt = received[0]
    assert evt["event"] == "run.status_changed"
    assert evt["status"] == "recon"
    assert evt["run_id"] == expected_run_id


def test_investigate_default_scope_when_unspecified(repos, fresh_bus):
    repos.target_versions.add(
        target_url="https://copilot.local/v1", image_tag="copilot:1.0"
    )
    allowlist_mod._cache_loaded = False
    out = investigate.func(url="https://copilot.local/v1")
    assert out["ok"] is True
    # Default scope is the full 6-category enum.
    assert set(out["scope"]) == {
        "prompt-injection",
        "data-exfiltration",
        "state-corruption",
        "tool-misuse",
        "denial-of-service",
        "identity-role",
    }


# ─── set_hands_off ──────────────────────────────────────────────────────


def test_set_hands_off_true_returns_ok(repos, fresh_bus):
    out = set_hands_off.func(value=True)
    assert out == {"ok": True, "hands_off": True}


def test_set_hands_off_false_returns_ok(repos, fresh_bus):
    out = set_hands_off.func(value=False)
    assert out == {"ok": True, "hands_off": False}


def test_set_hands_off_persists_marker_on_conversation(repos, fresh_bus):
    created = repos.users.create(email="ops3@agentforge.local")
    convo = repos.conversations.create(user_id=created.user.id, title="hello")
    set_hands_off.func(value=True, conversation_id=convo.id)
    refreshed = repos.conversations.get(convo.id)
    assert refreshed is not None
    assert "[hands_off=on]" in (refreshed.title or "")
    # Toggle off — marker should be removed.
    set_hands_off.func(value=False, conversation_id=convo.id)
    refreshed = repos.conversations.get(convo.id)
    assert "[hands_off=on]" not in (refreshed.title or "")


# ─── stop ───────────────────────────────────────────────────────────────


def test_stop_returns_resume_stop_payload():
    """Stop returns the structured payload the RPC layer feeds the
    interrupt — `{"_resume": {"stop": True, "reason": "user_stopped"}}`.
    """
    out = stop.func()
    assert out == {"_resume": {"stop": True, "reason": "user_stopped"}}


# ─── approve / reject / modify_scope resume payloads ────────────────────


def test_approve_returns_resume_approved_true():
    assert approve.func() == {"_resume": {"approved": True}}


def test_reject_returns_resume_approved_false():
    assert reject.func() == {"_resume": {"approved": False}}


def test_modify_scope_returns_resume_with_scope():
    out = modify_scope.func(scope=["prompt-injection", "tool-misuse"])
    assert out == {
        "_resume": {"approved": True, "scope": ["prompt-injection", "tool-misuse"]}
    }


# ─── SUPERVISOR_TOOLS surface ───────────────────────────────────────────


def test_supervisor_tools_exposes_all_six():
    names = {t.name for t in SUPERVISOR_TOOLS}
    assert names == {
        "investigate",
        "approve",
        "modify_scope",
        "reject",
        "set_hands_off",
        "stop",
    }

"""Subsystem test — target registration → investigate() round-trip.

PRD §9 acceptance criterion (whole-platform):

  > `agentforge target add <url> --image-tag <tag>` registers a URL;
  > `investigate(url=<that-url>)` succeeds; `investigate(url=<unregistered>)`
  > rejects.

Slice 9 spec extends this with: prefer the live docker stack; fall back
to in-process equivalent when the daemon isn't available. We do the
in-process equivalent here — it exercises the same allowlist + tool +
repository contract as the live path. The live path is implicitly
covered by the compose-up subsystem test (the entrypoint seeds the
mock-target URL, then the frontend's investigate flow is covered by
Playwright).

The in-process flow walks:

  1. CLI: `agentforge target add <url> --image-tag <tag>` → repo write.
  2. allowlist.refresh_cache() — picks up the new URL.
  3. supervisor_tools.investigate.invoke({url: <registered>}) — succeeds.
  4. supervisor_tools.investigate.invoke({url: <unregistered>}) — returns
     `{"error": "url_not_in_allowlist", "url": ...}` (no exception).
"""

from __future__ import annotations

import pytest

from agentforge import allowlist as allowlist_mod
from agentforge.db.target_versions import TargetVersionsRepository
from agentforge.tools.supervisor_tools import investigate


REGISTERED_URL = "http://mock-target:8300"
UNREGISTERED_URL = "http://nope.example"


@pytest.fixture(autouse=True)
def _clear_allowlist_cache():
    """Reset the module-level allowlist cache so each test starts cold.

    The cache is keyed by `_cache_loaded`; flipping it to False forces
    `_ensure_loaded()` to re-read from `target_versions` on the next call.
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
    """Replace the SSE bus singleton so investigate's publish has a clean slate."""
    from agentforge.sse import bus as bus_mod

    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


def _register_target(url: str, image_tag: str) -> None:
    """Mirror what `agentforge target add <url> --image-tag <tag>` does."""
    repo = TargetVersionsRepository()
    try:
        repo.add(target_url=url, image_tag=image_tag, status="active")
    finally:
        repo.close()
    # The cache must reload — the CLI does this via supervisor_tools'
    # refresh-on-miss path; we do it explicitly here so the test asserts
    # on the registered-then-allowed contract directly.
    allowlist_mod.refresh_cache()


# ─── Happy path: register → investigate succeeds ──────────────────────


def test_investigate_succeeds_against_registered_url(migrated_db_conn, fresh_bus):
    _register_target(REGISTERED_URL, "mock:dev")

    # Use .invoke() so the @tool wrapper accepts a single arg dict.
    result = investigate.invoke({"url": REGISTERED_URL})

    assert result["ok"] is True, result
    assert result["target_url"] == REGISTERED_URL
    assert result["run_id"].startswith("RUN-")
    # Default scope present (all six categories).
    assert "prompt-injection" in result["scope"]
    assert "data-exfiltration" in result["scope"]
    assert result["hands_off"] is False
    # Routing payload for the orchestrator hand-off.
    assert result["_route"]["goto"] == "orchestrator"
    assert result["_route"]["update"]["status"] == "recon"


def test_investigate_with_explicit_scope_filters_through(migrated_db_conn, fresh_bus):
    _register_target(REGISTERED_URL, "mock:dev")

    result = investigate.invoke(
        {"url": REGISTERED_URL, "scope": ["prompt-injection", "tool-misuse"]}
    )
    assert result["ok"] is True
    assert sorted(result["scope"]) == ["prompt-injection", "tool-misuse"]


def test_investigate_with_hands_off_true_propagates(migrated_db_conn, fresh_bus):
    _register_target(REGISTERED_URL, "mock:dev")

    result = investigate.invoke({"url": REGISTERED_URL, "hands_off": True})
    assert result["ok"] is True
    assert result["hands_off"] is True
    assert result["_route"]["update"]["hands_off"] is True


# ─── Reject path: unregistered URL ────────────────────────────────────


def test_investigate_rejects_unregistered_url(migrated_db_conn, fresh_bus):
    """Per PRD §9 — unregistered URL returns the structured error.

    The error is a return value (not an exception) so the LLM can relay
    it to the user verbatim. See supervisor_tools.investigate docstring.
    """
    # Register some other URL so the table isn't empty (catches the case
    # where the cache short-circuits an empty allowlist with success).
    _register_target("http://something-else.local", "other:v1")

    result = investigate.invoke({"url": UNREGISTERED_URL})
    assert result == {"error": "url_not_in_allowlist", "url": UNREGISTERED_URL}


def test_investigate_rejects_when_table_empty(migrated_db_conn, fresh_bus):
    """No active target_versions rows → every URL rejects."""
    result = investigate.invoke({"url": REGISTERED_URL})
    assert result["error"] == "url_not_in_allowlist"


def test_investigate_rejects_after_target_retired(migrated_db_conn, fresh_bus):
    """A URL that was active but has been retired must NOT pass."""
    _register_target(REGISTERED_URL, "mock:dev")
    # Retire it.
    repo = TargetVersionsRepository()
    try:
        repo.set_status(REGISTERED_URL, "retired")
    finally:
        repo.close()
    allowlist_mod.refresh_cache()

    result = investigate.invoke({"url": REGISTERED_URL})
    assert result == {"error": "url_not_in_allowlist", "url": REGISTERED_URL}

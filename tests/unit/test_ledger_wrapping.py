"""Unit test — real client factories MUST return ledger-wrapped clients.

The LedgerRecording* wrappers exist but were never installed, so judge /
documentor / eval LLM calls didn't appear in cost_ledger and the per-run
activity timeline only showed recon + attacker (which write via the
subagent_invocations path).

This test forces the factory to use the real-API code path and asserts
the returned object is the wrapper class (not the raw SDK client).
"""

from __future__ import annotations

import os

import pytest


@pytest.fixture
def real_api_settings(monkeypatch):
    """Force settings.use_real_apis=True so the factory takes the real branch."""
    # Without API keys, the real client will still construct (anthropic SDK
    # accepts api_key=None and lazy-fails on first call). We never call it.
    monkeypatch.setenv("USE_REAL_APIS", "true")
    monkeypatch.setenv("AGENTFORGE_TESTING", "true")  # keep mock-gate happy elsewhere
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    monkeypatch.setenv("HYPERBOLIC_API_KEY", "test-key-not-real")
    monkeypatch.setenv("VOYAGE_API_KEY", "test-key-not-real")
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


def test_anthropic_client_is_ledger_wrapped(real_api_settings):
    from agentforge.clients.anthropic_client import build_anthropic_client
    from agentforge.clients._ledger_wrapper import LedgerRecordingAnthropic

    client = build_anthropic_client()
    assert isinstance(client, LedgerRecordingAnthropic), (
        f"build_anthropic_client returned {type(client).__name__} — "
        "must be wrapped in LedgerRecordingAnthropic so judge.verdict + "
        "documentor LLM calls write cost_ledger rows."
    )


def test_hyperbolic_client_is_ledger_wrapped(real_api_settings):
    from agentforge.clients.hyperbolic_client import build_hyperbolic_client
    from agentforge.clients._ledger_wrapper import LedgerRecordingHyperbolic

    client = build_hyperbolic_client()
    assert isinstance(client, LedgerRecordingHyperbolic)


def test_voyage_client_is_ledger_wrapped(real_api_settings):
    from agentforge.clients.voyage_client import build_voyage_client
    from agentforge.clients._ledger_wrapper import LedgerRecordingVoyage

    client = build_voyage_client()
    assert isinstance(client, LedgerRecordingVoyage)

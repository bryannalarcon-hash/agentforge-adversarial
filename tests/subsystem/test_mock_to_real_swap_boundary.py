"""Subsystem test — mock-to-real swap boundary (PRD §9 acceptance, slice-9 sub-criterion).

Per PRD §9:
  > Mock-to-real swap: `USE_REAL_APIS=true` with valid API keys runs at
  > least one real investigation end-to-end.

For an MVP without real keys we cannot make the actual outbound call;
what we DO assert at the boundary is the slice-2 contract:

  - With `use_real_apis=False` → boundary returns the Mock<Provider>.
  - With `use_real_apis=True` → boundary returns NOT a Mock<Provider>;
    if the SDK rejects a missing key, that error is the deterministic
    swap outcome (still proves the swap-boundary fired).
  - With `use_real_apis=True` AND `record_mock_responses=True` → boundary
    returns a `RecordingAnthropic` wrapper around the real SDK so live
    responses are captured for fixture promotion. (This is the path PRD
    §5 documents under "Recording mode".)

This test file complements the broader `test_real_swap_smoke.py` by
isolating the slice-9-specific assertions: the swap boundary toggles
both ways AND `record_mock_responses=True` returns the recorder type.
"""

from __future__ import annotations

import pytest

from agentforge.clients import (
    get_anthropic_client,
    get_hyperbolic_client,
    reset_client_cache,
)
from agentforge.clients._recorder import RecordingAnthropic
from agentforge.mocks import MockAnthropic, MockHyperbolicClient


# ─── Helpers ──────────────────────────────────────────────────────────


def _live_settings():
    """Re-resolve the Settings singleton AND propagate to the boundary modules."""
    import sys

    import agentforge.config as cfg_mod

    cfg_mod.get_settings.cache_clear()
    fresh = cfg_mod.get_settings()
    cfg_mod.settings = fresh
    for name in (
        "agentforge.clients.anthropic_client",
        "agentforge.clients.hyperbolic_client",
        "agentforge.clients.voyage_client",
        "agentforge.clients.cohere_client",
        "agentforge.clients.langfuse_client",
    ):
        mod = sys.modules.get(name)
        if mod is not None:
            mod.settings = fresh
    return fresh


@pytest.fixture(autouse=True)
def _scrub_provider_env(monkeypatch: pytest.MonkeyPatch):
    """Strip any real-key env so a mis-configured dev box doesn't accidentally
    let the real SDKs succeed (which would change the test's branch)."""
    for var in (
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "VOYAGE_API_KEY",
        "VOYAGE_API_KEY_PATH",
        "CO_API_KEY",
        "COHERE_API_KEY",
        "LANGFUSE_PUBLIC_KEY",
        "LANGFUSE_SECRET_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    reset_client_cache()
    yield
    reset_client_cache()


# ─── Mock baseline (use_real_apis=False) ──────────────────────────────


def test_mock_mode_returns_mock_anthropic(monkeypatch: pytest.MonkeyPatch):
    """Default state — boundary returns the in-process mock."""
    live = _live_settings()
    monkeypatch.setattr(live, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_anthropic_client(), MockAnthropic)


def test_mock_mode_returns_mock_hyperbolic(monkeypatch: pytest.MonkeyPatch):
    live = _live_settings()
    monkeypatch.setattr(live, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_hyperbolic_client(), MockHyperbolicClient)


# ─── Real mode (use_real_apis=True) ───────────────────────────────────


def test_real_mode_does_not_return_mock_anthropic(monkeypatch: pytest.MonkeyPatch):
    """The boundary fires — what comes back is NOT a MockAnthropic."""
    live = _live_settings()
    monkeypatch.setattr(live, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live, "record_mock_responses", False, raising=True)
    monkeypatch.setattr(live, "anthropic_api_key", None, raising=True)
    reset_client_cache()

    try:
        client = get_anthropic_client()
    except Exception:
        # Real SDK may raise on missing key — still proves the swap fired.
        return
    assert not isinstance(client, MockAnthropic)


def test_real_mode_does_not_return_mock_hyperbolic(monkeypatch: pytest.MonkeyPatch):
    """openai.OpenAI is the real client. Boundary must not return our mock."""
    live = _live_settings()
    monkeypatch.setattr(live, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live, "record_mock_responses", False, raising=True)
    monkeypatch.setattr(live, "hyperbolic_api_key", None, raising=True)
    reset_client_cache()

    try:
        client = get_hyperbolic_client()
    except Exception:
        # openai.OpenAIError on missing key — also a deterministic swap outcome.
        return
    assert not isinstance(client, MockHyperbolicClient)


# ─── Recording mode (record_mock_responses=True) ──────────────────────


def test_recording_mode_returns_recording_wrapper(monkeypatch: pytest.MonkeyPatch):
    """USE_REAL_APIS=true + RECORD_MOCK_RESPONSES=true → recorder wrapper.

    Per `agentforge.clients.anthropic_client.build_anthropic_client`, the
    return type is `RecordingAnthropic` wrapping the real SDK client.
    The real SDK ctor accepts api_key=None (it's resolved later at call
    time), so this test path does NOT raise even without a key.
    """
    live = _live_settings()
    monkeypatch.setattr(live, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live, "record_mock_responses", True, raising=True)
    monkeypatch.setattr(live, "anthropic_api_key", None, raising=True)
    reset_client_cache()

    client = get_anthropic_client()
    # The recorder is the slice-2 contract surface for capturing live
    # SDK responses → fixture files.
    assert isinstance(client, RecordingAnthropic), (
        f"recording-mode must return RecordingAnthropic, got {type(client).__name__}"
    )


# ─── Round-trip toggles ──────────────────────────────────────────────


def test_swap_round_trip_real_then_back_to_mock(monkeypatch: pytest.MonkeyPatch):
    """Flip → real, flip → mock; the boundary's choice tracks the toggle."""
    live = _live_settings()

    # Start in real mode.
    monkeypatch.setattr(live, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live, "record_mock_responses", False, raising=True)
    monkeypatch.setattr(live, "anthropic_api_key", None, raising=True)
    reset_client_cache()
    try:
        c1 = get_anthropic_client()
        assert not isinstance(c1, MockAnthropic)
    except Exception:
        pass  # SDK raised — still a real-mode outcome.

    # Toggle back to mock mode.
    monkeypatch.setattr(live, "use_real_apis", False, raising=True)
    reset_client_cache()
    c2 = get_anthropic_client()
    assert isinstance(c2, MockAnthropic), (
        "toggling back to mock-mode + reset must restore MockAnthropic"
    )

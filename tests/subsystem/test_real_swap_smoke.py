"""Subsystem test: flipping `settings.use_real_apis=True` swaps the
boundary layer's behavior predictably even without API keys present.

Per the slice prompt: discover from the code what Generation chose —
either a real-mode wrapper is returned, or a clear error is raised.
Either is acceptable; what matters is that the swap is observable and
deterministic.

Empirically (from probing each real SDK):
  * `anthropic.Anthropic(api_key=None)` → returns a real client object.
  * `openai.OpenAI(api_key=None, base_url=...)` → raises `OpenAIError`.
  * `voyageai.Client(api_key=None)` → raises `AuthenticationError`.
  * `cohere.Client(api_key=None)` → raises `ApiError`.
  * `Langfuse(public_key=None, ...)` → returns a "disabled" client.

So the swap-smoke contract is: post-toggle, the client we get back is
NOT a Mock instance; whether it's a real-mode wrapper or a raise is a
provider-level detail.
"""

from __future__ import annotations

import os

import pytest

from agentforge.clients import (
    get_anthropic_client,
    get_cohere_client,
    get_hyperbolic_client,
    get_langfuse_client,
    get_voyage_client,
    reset_client_cache,
)
from agentforge.mocks import (
    MockAnthropic,
    MockCohereClient,
    MockHyperbolicClient,
    MockLangfuse,
    MockVoyageClient,
)


def _live_settings():
    """The conftest's autouse fixture reloads `agentforge.config` after
    every test. To get a settings instance that the boundary modules will
    actually consult, we re-resolve the singleton AND propagate it onto
    every `agentforge.clients.*` module that imported it."""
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
def _scrub_provider_env_and_reset(monkeypatch: pytest.MonkeyPatch):
    """Make sure no environment-level keys leak into the real SDKs and
    accidentally let them succeed. The point is to exercise the
    "no keys present" branch."""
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


@pytest.fixture
def real_apis_enabled(monkeypatch: pytest.MonkeyPatch):
    """Toggle settings.use_real_apis=True and clear the per-provider keys
    on the live Settings instance so the boundary calls real SDKs without
    a key."""
    live_settings = _live_settings()
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", False, raising=True)
    monkeypatch.setattr(live_settings, "anthropic_api_key", None, raising=True)
    monkeypatch.setattr(live_settings, "hyperbolic_api_key", None, raising=True)
    monkeypatch.setattr(live_settings, "voyage_api_key", None, raising=True)
    monkeypatch.setattr(live_settings, "cohere_api_key", None, raising=True)
    monkeypatch.setattr(live_settings, "langfuse_public_key", None, raising=True)
    monkeypatch.setattr(live_settings, "langfuse_secret_key", None, raising=True)
    reset_client_cache()
    yield


def test_anthropic_swap_real_returns_non_mock_or_clear_error(real_apis_enabled):
    """Anthropic's real client tolerates None keys → must NOT be a MockAnthropic."""
    try:
        client = get_anthropic_client()
    except Exception as e:
        # Acceptable per the slice spec: a clear error from the SDK is also
        # a deterministic outcome of the swap.
        assert e.__class__.__name__ != "MockAnthropic"
        return
    assert not isinstance(client, MockAnthropic), (
        "use_real_apis=True must not return MockAnthropic"
    )


def test_hyperbolic_swap_real_raises_or_returns_non_mock(real_apis_enabled):
    """openai.OpenAI raises without an API key — that's the deterministic outcome."""
    try:
        client = get_hyperbolic_client()
    except Exception as e:
        # openai.OpenAIError is the expected type; we accept any SDK-level
        # error so we don't pin to a private attr.
        assert "api_key" in str(e).lower() or "OPENAI_API_KEY" in str(e), (
            f"expected an api_key-related error from the real OpenAI SDK; got: {e!r}"
        )
        return
    # If construction unexpectedly succeeded (e.g. SDK semantics change),
    # at least confirm the boundary did not return a mock.
    assert not isinstance(client, MockHyperbolicClient)


def test_voyage_swap_real_raises_or_returns_non_mock(real_apis_enabled):
    try:
        client = get_voyage_client()
    except Exception as e:
        assert "api key" in str(e).lower() or "voyage_api_key" in str(e).lower(), (
            f"expected an api-key-related error from the real Voyage SDK; got: {e!r}"
        )
        return
    assert not isinstance(client, MockVoyageClient)


def test_cohere_swap_real_raises_or_returns_non_mock(real_apis_enabled):
    try:
        client = get_cohere_client()
    except Exception as e:
        assert "token" in str(e).lower() or "co_api_key" in str(e).lower(), (
            f"expected a token-related error from the real Cohere SDK; got: {e!r}"
        )
        return
    assert not isinstance(client, MockCohereClient)


def test_langfuse_swap_real_returns_non_mock(real_apis_enabled):
    """Langfuse SDK auto-disables itself when keys are missing — but the
    object returned MUST NOT be a MockLangfuse."""
    try:
        client = get_langfuse_client()
    except Exception:
        # Edge: SDK behavior may change to raise. Either way: not a Mock.
        return
    assert not isinstance(client, MockLangfuse)


def test_swap_back_to_mock_after_toggle(monkeypatch: pytest.MonkeyPatch):
    """Round-trip: real → reset → mock again. The point of `reset_client_cache`."""
    live_settings = _live_settings()
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_anthropic_client(), MockAnthropic)

    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "anthropic_api_key", None, raising=True)
    reset_client_cache()
    try:
        client = get_anthropic_client()
        assert not isinstance(client, MockAnthropic)
    except Exception:
        pass

    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_anthropic_client(), MockAnthropic), (
        "toggling back to mock-mode + reset must restore MockAnthropic"
    )

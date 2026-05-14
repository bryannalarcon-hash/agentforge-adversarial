"""Unit tests for `agentforge.clients` — the mock↔real boundary layer.

Acceptance: `USE_REAL_APIS=true` swaps the client at the boundary.

Strategy:
  * Default (use_real_apis=False) → factories return MockX instances.
  * Toggle settings to True, call reset_client_cache(), inspect the result.
    For providers where the real SDK requires keys (openai, voyage, cohere),
    construction will raise; we treat that as a predictable "real-mode
    selected" signal. For providers that tolerate None keys (anthropic,
    langfuse), we assert the result is NOT a Mock (it's the real SDK or a
    Recording wrapper).
  * record_mock_responses=True wraps real client in a Recording wrapper.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from agentforge.clients import (
    get_anthropic_client,
    get_cohere_client,
    get_hyperbolic_client,
    get_langfuse_client,
    get_voyage_client,
    reset_client_cache,
)
from agentforge.clients._recorder import (
    RecordingAnthropic,
    RecordingCohere,
    RecordingOpenAI,
    RecordingVoyage,
)
from agentforge.mocks import (
    MockAnthropic,
    MockCohereClient,
    MockHyperbolicClient,
    MockLangfuse,
    MockVoyageClient,
)


def _live_settings():
    """The conftest's autouse fixture reloads `agentforge.config` after every
    test, which detaches any module-level `settings` references that were
    captured at import time. This helper re-resolves the singleton on
    demand AND rebinds it onto every `agentforge.clients.*` module so the
    boundary code reads the same instance the test mutates.

    Returns the current canonical Settings object."""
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
def _reset_caches():
    reset_client_cache()
    yield
    reset_client_cache()


@pytest.fixture
def live_settings():
    """Per-test handle on the canonical Settings singleton, kept consistent
    across the boundary modules. Replaces the module-level import that
    would otherwise be stale after conftest's config-reload fixture."""
    return _live_settings()


# ─────────────────────────────────────────────────────────────────────────
# Mock-mode (default): each factory returns the in-process Mock.
# ─────────────────────────────────────────────────────────────────────────

def test_anthropic_returns_mock_when_use_real_apis_false(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", False, raising=True)
    reset_client_cache()
    assert isinstance(get_anthropic_client(), MockAnthropic)


def test_hyperbolic_returns_mock_when_use_real_apis_false(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_hyperbolic_client(), MockHyperbolicClient)


def test_voyage_returns_mock_when_use_real_apis_false(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_voyage_client(), MockVoyageClient)


def test_cohere_returns_mock_when_use_real_apis_false(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_cohere_client(), MockCohereClient)


def test_langfuse_returns_mock_when_use_real_apis_false(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    assert isinstance(get_langfuse_client(), MockLangfuse)


# ─────────────────────────────────────────────────────────────────────────
# Toggle + reset_client_cache → real-mode wrapper class is selected.
# We patch the real SDK constructors so we don't actually instantiate
# anything that needs the network. The point is: the boundary code path
# is exercised, and either a real-mode object is returned (or a Recording
# wrapper if recording is enabled).
# ─────────────────────────────────────────────────────────────────────────

class _SentinelRealClient:
    """Stand-in for whatever the real SDK constructor returns."""

    def __init__(self, **kwargs):
        # Fake nested namespaces for Recording wrappers to grab.
        self.kwargs = kwargs
        self.messages = type("M", (), {"create": lambda self, **k: None})()
        # OpenAI shape:
        self.chat = type(
            "C", (), {"completions": type("CC", (), {"create": lambda self, **k: None})()}
        )()


def test_anthropic_real_mode_selects_recording_wrapper_when_recording_on(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", True, raising=True)
    reset_client_cache()

    # Patch the real `anthropic.Anthropic` constructor — boundary imports it
    # locally inside build_anthropic_client.
    from agentforge.clients._ledger_wrapper import LedgerRecordingAnthropic
    import anthropic
    with patch.object(anthropic, "Anthropic", return_value=_SentinelRealClient()):
        client = get_anthropic_client()
    # Ledger wrapper is the outermost layer; recording wrapper is inside.
    assert isinstance(client, LedgerRecordingAnthropic)
    assert isinstance(client._real, RecordingAnthropic), (
        "with record_mock_responses=True, the inner wrapper must be RecordingAnthropic"
    )


def test_anthropic_real_mode_returns_real_client_when_recording_off(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", False, raising=True)
    reset_client_cache()
    from agentforge.clients._ledger_wrapper import LedgerRecordingAnthropic
    import anthropic
    sentinel = _SentinelRealClient()
    with patch.object(anthropic, "Anthropic", return_value=sentinel):
        client = get_anthropic_client()
    # Real client is now ALWAYS wrapped in the ledger recorder so judge +
    # documentor LLM calls write cost_ledger rows. The sentinel is inside.
    assert isinstance(client, LedgerRecordingAnthropic)
    assert client._real is sentinel
    assert not isinstance(client, MockAnthropic)


def test_hyperbolic_real_mode_selects_recording_wrapper(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", True, raising=True)
    reset_client_cache()
    from agentforge.clients._ledger_wrapper import LedgerRecordingHyperbolic
    import openai
    with patch.object(openai, "OpenAI", return_value=_SentinelRealClient()):
        client = get_hyperbolic_client()
    assert isinstance(client, LedgerRecordingHyperbolic)
    assert isinstance(client._real, RecordingOpenAI)


def test_hyperbolic_real_mode_passthrough_when_no_recording(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", False, raising=True)
    reset_client_cache()
    from agentforge.clients._ledger_wrapper import LedgerRecordingHyperbolic
    import openai
    sentinel = _SentinelRealClient()
    with patch.object(openai, "OpenAI", return_value=sentinel):
        client = get_hyperbolic_client()
    assert isinstance(client, LedgerRecordingHyperbolic)
    assert client._real is sentinel
    assert not isinstance(client, MockHyperbolicClient)


def test_voyage_real_mode_selects_recording_wrapper(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", True, raising=True)
    reset_client_cache()
    from agentforge.clients._ledger_wrapper import LedgerRecordingVoyage
    import voyageai
    with patch.object(voyageai, "Client", return_value=_SentinelRealClient()):
        client = get_voyage_client()
    assert isinstance(client, LedgerRecordingVoyage)
    assert isinstance(client._real, RecordingVoyage)


def test_voyage_real_mode_passthrough_when_no_recording(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", False, raising=True)
    reset_client_cache()
    from agentforge.clients._ledger_wrapper import LedgerRecordingVoyage
    import voyageai
    sentinel = _SentinelRealClient()
    with patch.object(voyageai, "Client", return_value=sentinel):
        client = get_voyage_client()
    assert isinstance(client, LedgerRecordingVoyage)
    assert client._real is sentinel
    assert not isinstance(client, MockVoyageClient)


def test_cohere_real_mode_selects_recording_wrapper(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", True, raising=True)
    reset_client_cache()
    import cohere
    with patch.object(cohere, "Client", return_value=_SentinelRealClient()):
        client = get_cohere_client()
    assert isinstance(client, RecordingCohere)


def test_cohere_real_mode_passthrough_when_no_recording(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", False, raising=True)
    reset_client_cache()
    import cohere
    sentinel = _SentinelRealClient()
    with patch.object(cohere, "Client", return_value=sentinel):
        client = get_cohere_client()
    assert client is sentinel
    assert not isinstance(client, MockCohereClient)


def test_langfuse_real_mode_returns_real_no_recorder(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    """Langfuse has no Recording wrapper (write-only telemetry, per design)."""
    monkeypatch.setattr(live_settings, "use_real_apis", True, raising=True)
    monkeypatch.setattr(live_settings, "record_mock_responses", True, raising=True)  # ignored
    reset_client_cache()
    import langfuse
    sentinel = _SentinelRealClient()
    with patch.object(langfuse, "Langfuse", return_value=sentinel):
        client = get_langfuse_client()
    assert client is sentinel
    assert not isinstance(client, MockLangfuse)


# ─────────────────────────────────────────────────────────────────────────
# Cache semantics: lru_cache + reset_client_cache.
# ─────────────────────────────────────────────────────────────────────────

def test_get_anthropic_client_is_cached_per_process(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    a = get_anthropic_client()
    b = get_anthropic_client()
    assert a is b, "lru_cache should return the same instance on the second call"


def test_reset_client_cache_returns_fresh_instance(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    a = get_anthropic_client()
    reset_client_cache()
    b = get_anthropic_client()
    assert a is not b


def test_reset_client_cache_resets_all_providers(
    monkeypatch: pytest.MonkeyPatch, live_settings
):
    monkeypatch.setattr(live_settings, "use_real_apis", False, raising=True)
    reset_client_cache()
    a1 = get_hyperbolic_client()
    v1 = get_voyage_client()
    c1 = get_cohere_client()
    l1 = get_langfuse_client()
    reset_client_cache()
    assert a1 is not get_hyperbolic_client()
    assert v1 is not get_voyage_client()
    assert c1 is not get_cohere_client()
    assert l1 is not get_langfuse_client()


# ─────────────────────────────────────────────────────────────────────────
# Recorder behavior (in-memory state).
# ─────────────────────────────────────────────────────────────────────────

def test_recording_anthropic_records_keyed_by_input_hash():
    from agentforge.mocks._fixtures import clear_recorded, get_recorded
    from agentforge.mocks._hashing import hash_messages

    clear_recorded("anthropic")

    class _RealStub:
        class messages:
            @staticmethod
            def create(**kwargs):
                return {"echo": kwargs.get("messages")}

        # Using class attribute namespace shape:
        def __init__(self):
            self.messages = self.messages

    real = _RealStub()
    rec = RecordingAnthropic(real)
    payload = {
        "model": "claude-haiku-4-5-20251001",
        "messages": [{"role": "user", "content": "rec-1"}],
        "system": "sys-prompt",
    }
    resp = rec.messages.create(**payload)
    assert resp == {"echo": payload["messages"]}

    expected_key = hash_messages(
        messages=payload["messages"], system=payload["system"], model=payload["model"]
    )
    recorded = get_recorded("anthropic")
    assert expected_key in recorded
    assert recorded[expected_key] == {"echo": payload["messages"]}

    clear_recorded("anthropic")

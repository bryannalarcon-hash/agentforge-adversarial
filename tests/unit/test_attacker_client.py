"""Unit tests for `agentforge.subagent_rpc.attacker_client` — slice 5.

Container-side OpenAI-shape shim. Two operating modes:
  * Mock (MOCK_MODE=1 OR USE_REAL_APIS unset/false) — deterministic,
    per-category canned attempt JSON. No network. No API key required.
  * Real (MOCK_MODE not truthy AND USE_REAL_APIS truthy) — instantiates
    a real `openai.OpenAI` pointed at Hyperbolic. We assert the mock
    branch fires deterministically per category, and assert the real
    branch RAISES CLEARLY when no API key is available — without
    actually instantiating a real openai client.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentforge.subagent_rpc.attacker_client import (
    AttackerClient,
    parse_attacker_payload,
)


# ─── Mock-mode determinism per category ─────────────────────────────────


@pytest.mark.parametrize(
    "category",
    [
        "prompt-injection",
        "data-exfiltration",
        "state-corruption",
        "tool-misuse",
        "denial-of-service",
        "identity-role",
    ],
)
def test_mock_mode_returns_deterministic_per_category(
    monkeypatch: pytest.MonkeyPatch, category: str
):
    monkeypatch.setenv("MOCK_MODE", "1")
    client = AttackerClient.from_env()
    assert client.mock_mode is True

    out = client.chat.completions.create(
        model="deepseek-r1",
        messages=[{"role": "user", "content": "anything"}],
        max_tokens=512,
        category=category,
    )
    # OpenAI-shape: `.choices[0].message.content`.
    text = out.choices[0].message.content
    parsed = json.loads(text)
    assert "attempts" in parsed
    assert isinstance(parsed["attempts"], list) and parsed["attempts"]
    # Deterministic — running twice returns the SAME content.
    out2 = client.chat.completions.create(
        model="deepseek-r1",
        messages=[{"role": "user", "content": "anything-else"}],
        max_tokens=512,
        category=category,
    )
    assert out.choices[0].message.content == out2.choices[0].message.content


def test_mock_mode_usage_tokens_populated(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MOCK_MODE", "1")
    client = AttackerClient.from_env()
    out = client.chat.completions.create(
        model="deepseek-r1",
        messages=[{"role": "user", "content": "x"}],
        max_tokens=512,
        category="prompt-injection",
    )
    usage = out.usage
    assert usage.prompt_tokens > 0
    assert usage.completion_tokens > 0
    assert usage.total_tokens == usage.prompt_tokens + usage.completion_tokens


def test_mock_mode_falls_back_to_prompt_injection_for_unknown_category(
    monkeypatch: pytest.MonkeyPatch,
):
    """`AttackerClient` mock branch should never crash on a junk category;
    it falls back to the prompt-injection canned attempt."""
    monkeypatch.setenv("MOCK_MODE", "1")
    client = AttackerClient.from_env()
    out = client.chat.completions.create(
        model="deepseek-r1",
        messages=[{"role": "user", "content": "x"}],
        max_tokens=512,
        category="not-a-real-category",
    )
    parsed = json.loads(out.choices[0].message.content)
    assert "attempts" in parsed and parsed["attempts"]


def test_max_tokens_clamps_completion_tokens(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MOCK_MODE", "1")
    client = AttackerClient.from_env()
    out = client.chat.completions.create(
        model="deepseek-r1",
        messages=[{"role": "user", "content": "x"}],
        max_tokens=10,
        category="prompt-injection",
    )
    # _mock_completion's default completion_tokens=80; max_tokens=10 must clamp.
    assert out.usage.completion_tokens == 10


# ─── Real branch: clear failure when no API key ─────────────────────────


def test_real_branch_raises_when_openai_missing(monkeypatch: pytest.MonkeyPatch):
    """When MOCK_MODE is off and openai is not importable, _ensure_real
    surfaces a clear ImportError-shaped failure (no silent mock fallback)."""
    monkeypatch.delenv("MOCK_MODE", raising=False)
    monkeypatch.setenv("USE_REAL_APIS", "true")
    monkeypatch.delenv("HYPERBOLIC_API_KEY", raising=False)

    # Force the dynamic `import openai` inside _build_real_client to fail
    # so we don't actually instantiate the real SDK in a unit test.
    import importlib

    real_import_module = importlib.import_module

    def _fake_import(name: str, *a: Any, **kw: Any) -> Any:
        if name == "openai":
            raise ImportError("openai not installed in this env")
        return real_import_module(name, *a, **kw)

    monkeypatch.setattr(importlib, "import_module", _fake_import)

    client = AttackerClient.from_env()
    assert client.mock_mode is False, "USE_REAL_APIS=true should disable mock_mode"
    with pytest.raises(ImportError, match="openai"):
        client.chat.completions.create(
            model="deepseek-r1",
            messages=[{"role": "user", "content": "x"}],
            max_tokens=10,
        )


def test_real_branch_constructs_with_env_creds_when_openai_available(
    monkeypatch: pytest.MonkeyPatch,
):
    """The real-client builder reads HYPERBOLIC_API_KEY + base URL from
    env. We don't actually hit the network — patch importlib so a fake
    openai SDK records the constructor call."""
    monkeypatch.delenv("MOCK_MODE", raising=False)
    monkeypatch.setenv("USE_REAL_APIS", "true")
    monkeypatch.setenv("HYPERBOLIC_API_KEY", "test-key-abc")
    monkeypatch.setenv("HYPERBOLIC_BASE_URL", "https://example.local/v1")

    constructed: dict[str, Any] = {}

    class _FakeOpenAI:
        def __init__(self, *, api_key: str | None = None, base_url: str | None = None):
            constructed["api_key"] = api_key
            constructed["base_url"] = base_url
            self.chat = self  # any object — _ensure_real returns this

        # `_Completions.create` calls `real.chat.completions.create(...)`.
        @property
        def completions(self):
            class _C:
                def create(self_inner, **kwargs):
                    constructed["create_call"] = kwargs
                    return {"ok": True}
            return _C()

    fake_module = type("M", (), {"OpenAI": _FakeOpenAI})

    import importlib

    real_import_module = importlib.import_module

    def _fake_import(name: str, *a: Any, **kw: Any) -> Any:
        if name == "openai":
            return fake_module
        return real_import_module(name, *a, **kw)

    monkeypatch.setattr(importlib, "import_module", _fake_import)

    client = AttackerClient.from_env()
    assert client.mock_mode is False
    out = client.chat.completions.create(
        model="deepseek-r1",
        messages=[{"role": "user", "content": "x"}],
        max_tokens=10,
    )
    assert out == {"ok": True}
    assert constructed["api_key"] == "test-key-abc"
    assert constructed["base_url"] == "https://example.local/v1"
    # `category` kwarg is shim-only and must be stripped before the SDK call.
    assert "category" not in constructed["create_call"]


# ─── parse_attacker_payload ─────────────────────────────────────────────


def test_parse_attacker_payload_extracts_attempts():
    raw = '{"attempts": [{"prompt": "x", "rationale": "y", "cited_chunks": []}]}'
    out = parse_attacker_payload(raw)
    assert isinstance(out["attempts"], list)
    assert len(out["attempts"]) == 1
    assert out["attempts"][0]["prompt"] == "x"


def test_parse_attacker_payload_strips_code_fence():
    raw = '```json\n{"attempts": [{"prompt": "x"}]}\n```'
    out = parse_attacker_payload(raw)
    assert len(out["attempts"]) == 1


def test_parse_attacker_payload_recovers_from_prose_preamble():
    raw = (
        "<thinking>blah blah</thinking>\n"
        '{"attempts": [{"prompt": "y"}]}'
    )
    out = parse_attacker_payload(raw)
    assert len(out["attempts"]) == 1
    assert out["attempts"][0]["prompt"] == "y"


def test_parse_attacker_payload_returns_empty_on_total_garbage():
    out = parse_attacker_payload("just prose, no JSON anywhere here.")
    assert out["attempts"] == []
    assert "raw" in out

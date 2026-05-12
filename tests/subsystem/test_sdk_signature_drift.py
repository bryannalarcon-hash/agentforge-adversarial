"""Subsystem test: each mock's `SDK_SURFACE` must list ONLY parameters
the real SDK's corresponding method actually accepts.

PRD §3 Slice 2 acceptance:
> subsystem test confirms the mock SDK signatures match the real SDK
> signatures we'd swap in.

Strategy: import the real SDK class, walk into the relevant nested
namespace (e.g. `client.messages.create`), and confirm every name in
`mock.SDK_SURFACE[<dotted-path>]` exists in
`inspect.signature(real_method).parameters`.

If the real SDK isn't importable (no install), the test is skipped per
the slice spec — this test runs on machines that already pull the real
SDK from `pyproject.toml`'s dependency block (which the dev environment
DOES include).
"""

from __future__ import annotations

import inspect
import os
from typing import Any

import pytest


def _resolve_attr(root: Any, dotted: str) -> Any:
    obj = root
    for part in dotted.split("."):
        obj = getattr(obj, part)
    return obj


def _params_for(real_method: Any) -> set[str]:
    """All parameter names of the real method's signature (excluding `self`)."""
    sig = inspect.signature(real_method)
    return {n for n in sig.parameters if n != "self"}


def _check_surface(real_method: Any, declared: list[str]) -> list[str]:
    """Return any declared names missing from the real signature."""
    real = _params_for(real_method)
    return [name for name in declared if name not in real]


# Quiet down provider SDKs that complain about missing keys at import time.
@pytest.fixture(autouse=True)
def _benign_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("VOYAGE_API_KEY", "voy-test")
    monkeypatch.setenv("CO_API_KEY", "co-test")
    monkeypatch.setenv("COHERE_API_KEY", "co-test")
    yield


# ─── Anthropic ───────────────────────────────────────────────────────────

def test_mock_anthropic_surface_matches_real_sdk():
    try:
        import anthropic
    except ImportError:
        pytest.skip("real anthropic SDK not installed")

    from agentforge.mocks.mock_anthropic import SDK_SURFACE

    client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", "x"))
    for dotted, declared in SDK_SURFACE.items():
        real_method = _resolve_attr(client, dotted)
        missing = _check_surface(real_method, declared)
        assert not missing, (
            f"MockAnthropic.SDK_SURFACE['{dotted}'] declares params "
            f"absent from real anthropic.{dotted}: {missing}"
        )


# ─── Hyperbolic / OpenAI ─────────────────────────────────────────────────

def test_mock_hyperbolic_surface_matches_real_openai_sdk():
    try:
        import openai
    except ImportError:
        pytest.skip("real openai SDK not installed")

    from agentforge.mocks.mock_hyperbolic import SDK_SURFACE

    client = openai.OpenAI(
        api_key=os.environ.get("OPENAI_API_KEY", "x"),
        base_url="https://api.hyperbolic.xyz/v1",
    )
    for dotted, declared in SDK_SURFACE.items():
        real_method = _resolve_attr(client, dotted)
        missing = _check_surface(real_method, declared)
        assert not missing, (
            f"MockHyperbolicClient.SDK_SURFACE['{dotted}'] declares params "
            f"absent from real openai.{dotted}: {missing}"
        )


# ─── Voyage ──────────────────────────────────────────────────────────────

def test_mock_voyage_surface_matches_real_voyageai_sdk():
    try:
        import voyageai
    except ImportError:
        pytest.skip("real voyageai SDK not installed")

    from agentforge.mocks.mock_voyage import SDK_SURFACE

    client = voyageai.Client(api_key=os.environ.get("VOYAGE_API_KEY", "x"))
    for dotted, declared in SDK_SURFACE.items():
        real_method = _resolve_attr(client, dotted)
        missing = _check_surface(real_method, declared)
        assert not missing, (
            f"MockVoyageClient.SDK_SURFACE['{dotted}'] declares params "
            f"absent from real voyageai.{dotted}: {missing}"
        )


# ─── Cohere ──────────────────────────────────────────────────────────────

def test_mock_cohere_surface_matches_real_cohere_sdk():
    try:
        import cohere
    except ImportError:
        pytest.skip("real cohere SDK not installed")

    from agentforge.mocks.mock_cohere import SDK_SURFACE

    client = cohere.Client(api_key=os.environ.get("CO_API_KEY", "x"))
    for dotted, declared in SDK_SURFACE.items():
        real_method = _resolve_attr(client, dotted)
        missing = _check_surface(real_method, declared)
        assert not missing, (
            f"MockCohereClient.SDK_SURFACE['{dotted}'] declares params "
            f"absent from real cohere.{dotted}: {missing}"
        )


# ─── Langfuse ────────────────────────────────────────────────────────────
# Langfuse is more namespaced; we check the top-level methods we use.

def test_mock_langfuse_top_level_methods_exist_on_real_sdk():
    try:
        from langfuse import Langfuse
    except ImportError:
        pytest.skip("real langfuse SDK not installed")

    from agentforge.mocks.mock_langfuse import SDK_SURFACE

    lf = Langfuse(public_key="pk-test", secret_key="sk-test", host="http://localhost")

    # Top-level: trace, flush.
    for dotted, declared in SDK_SURFACE.items():
        # Skip nested dotted paths whose intermediate object only exists
        # after a `trace()` call — those are checked separately below.
        if "." in dotted:
            continue
        if not hasattr(lf, dotted):
            pytest.fail(f"real Langfuse client has no method '{dotted}'")
        real_method = getattr(lf, dotted)
        missing = _check_surface(real_method, declared)
        # Langfuse's `trace()` accepts **kwargs — sig may show 'kwargs'
        # rather than each individual name. Treat presence of VAR_KEYWORD
        # as accept-all.
        sig = inspect.signature(real_method)
        has_var_kw = any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        if has_var_kw:
            continue
        assert not missing, (
            f"MockLangfuse.SDK_SURFACE['{dotted}'] declares params "
            f"absent from real Langfuse.{dotted}: {missing}"
        )


def test_mock_langfuse_trace_span_method_exists_on_real_trace():
    """`trace.span(...)` is the entry point for sub-spans."""
    try:
        from langfuse import Langfuse
    except ImportError:
        pytest.skip("real langfuse SDK not installed")

    lf = Langfuse(public_key="pk-test", secret_key="sk-test", host="http://localhost")
    # Don't actually flush — just need an object to introspect.
    try:
        t = lf.trace(name="sig-probe")
    except Exception as e:
        pytest.skip(f"real langfuse refused trace creation in offline mode: {e}")
    assert hasattr(t, "span"), "real Langfuse trace must expose .span()"
    sig = inspect.signature(t.span)
    # The mock declares `name`, `input`, `output`, `metadata`, `level`,
    # `status_message`. The real method takes **kwargs in v2 — so a
    # VAR_KEYWORD presence is sufficient parity. Accept either explicit
    # listing OR var-kw absorption.
    has_var_kw = any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )
    if has_var_kw:
        return  # accept-all — passes parity by construction
    declared = ["name", "input", "output", "metadata", "level", "status_message"]
    real = {n for n in sig.parameters if n != "self"}
    missing = [n for n in declared if n not in real]
    assert not missing, f"trace.span missing {missing} on real SDK"

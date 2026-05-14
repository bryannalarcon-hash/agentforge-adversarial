"""Boundary for Anthropic. The ONLY module that may `import anthropic`."""

from __future__ import annotations

from typing import Any

from agentforge.config import settings
from agentforge.mocks import get_mock_anthropic_client


def build_anthropic_client() -> Any:
    """Return a real `anthropic.Anthropic` or `MockAnthropic` per settings.

    With `record_mock_responses=True` and `use_real_apis=True`, wraps the
    real client so each `messages.create()` call is captured to the
    in-memory recorder for later promotion to a fixture file.

    Q-008 gate: requesting a mock outside `AGENTFORGE_TESTING=true`
    raises RuntimeError so production never silently degrades.
    """
    if not settings.use_real_apis:
        from agentforge.clients._mock_gate import assert_mock_allowed
        assert_mock_allowed("Anthropic")
        return get_mock_anthropic_client()

    # Local import keeps the real SDK out of the import graph for
    # mock-only runs and makes the boundary unambiguous: the only
    # `import anthropic` in the codebase is right here.
    import anthropic  # noqa: PLC0415

    api_key = (
        settings.anthropic_api_key.get_secret_value()
        if settings.anthropic_api_key is not None
        else None
    )
    real = anthropic.Anthropic(api_key=api_key)

    if settings.record_mock_responses:
        from agentforge.clients._recorder import RecordingAnthropic  # noqa: PLC0415

        return RecordingAnthropic(real)
    return real

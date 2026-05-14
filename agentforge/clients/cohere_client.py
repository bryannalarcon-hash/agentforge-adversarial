"""Boundary for Cohere rerank. The ONLY module that may `import cohere`."""

from __future__ import annotations

from typing import Any

from agentforge.config import settings
from agentforge.mocks import get_mock_cohere_client


def build_cohere_client() -> Any:
    """Q-008 gate: mock requested without AGENTFORGE_TESTING=true → RuntimeError."""
    if not settings.use_real_apis:
        from agentforge.clients._mock_gate import assert_mock_allowed
        assert_mock_allowed("Cohere")
        return get_mock_cohere_client()

    import cohere  # noqa: PLC0415

    api_key = (
        settings.cohere_api_key.get_secret_value()
        if settings.cohere_api_key is not None
        else None
    )
    real = cohere.Client(api_key=api_key)

    if settings.record_mock_responses:
        from agentforge.clients._recorder import RecordingCohere  # noqa: PLC0415

        return RecordingCohere(real)
    return real

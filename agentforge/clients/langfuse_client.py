"""Boundary for Langfuse tracing. The ONLY module that may `import langfuse`.

No recorder wrapper for Langfuse: traces are write-only telemetry, not
calls whose responses we'd want to capture for replay.
"""

from __future__ import annotations

from typing import Any

from agentforge.config import settings
from agentforge.mocks import get_mock_langfuse_client


def build_langfuse_client() -> Any:
    if not settings.use_real_apis:
        return get_mock_langfuse_client()

    from langfuse import Langfuse  # noqa: PLC0415

    public_key = (
        settings.langfuse_public_key.get_secret_value()
        if settings.langfuse_public_key is not None
        else None
    )
    secret_key = (
        settings.langfuse_secret_key.get_secret_value()
        if settings.langfuse_secret_key is not None
        else None
    )
    return Langfuse(
        public_key=public_key,
        secret_key=secret_key,
        host=settings.langfuse_host,
    )

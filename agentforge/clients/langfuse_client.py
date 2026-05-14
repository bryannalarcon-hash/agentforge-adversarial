"""Boundary for Langfuse tracing. The ONLY module that may `import langfuse`.

No recorder wrapper for Langfuse: traces are write-only telemetry, not
calls whose responses we'd want to capture for replay.
"""

from __future__ import annotations

import contextlib
from typing import Any

from agentforge.config import settings
from agentforge.mocks import get_mock_langfuse_client


def build_langfuse_client() -> Any:
    """Q-008 gate: mock requested without AGENTFORGE_TESTING=true → RuntimeError."""
    if not settings.use_real_apis:
        from agentforge.clients._mock_gate import assert_mock_allowed
        assert_mock_allowed("Langfuse")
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


@contextlib.contextmanager
def agent_span(*, agent_name: str, run_id: str | None, **metadata: Any):
    """Context manager that records a Langfuse trace+span for an agent node.

    No-op when run_id is None (chat-only Supervisor turns shouldn't pollute
    the trace view). Catches all exceptions inside the wrapping logic so
    telemetry failures never crash the agent.

    Usage:
        async def orchestrator_node(state):
            with agent_span(agent_name="orchestrator",
                            run_id=state.get("run_id"),
                            status_in=state.get("status")) as span:
                ...
                span.update(metadata={"status_out": ...})
    """
    if not run_id:
        yield None
        return

    from agentforge.clients import get_langfuse_client

    span = None
    try:
        lf = get_langfuse_client()
        trace = lf.trace(
            name=agent_name,
            session_id=run_id,
            metadata={"run_id": run_id, **metadata},
        )
        # Some SDKs return a trace that can hold spans; if .span() exists, use it.
        # Otherwise the trace itself is the span surface.
        span = trace.span(name=agent_name, metadata={"run_id": run_id, **metadata}) \
            if hasattr(trace, "span") else trace
    except Exception:
        span = None

    try:
        yield span
    finally:
        if span is not None:
            try:
                if hasattr(span, "end"):
                    span.end()
            except Exception:
                pass

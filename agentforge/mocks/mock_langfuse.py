"""No-op trace writer compatible with the Langfuse v2 SDK shape.

API surface:
    lf = Langfuse(...)
    trace = lf.trace(name=..., user_id=..., metadata={...})
    span = trace.span(name=..., input=..., metadata={...})
    span.end(output=..., metadata={...})
    lf.flush()

The mock keeps each trace/span in memory and (optionally) dumps them as
JSONL to `${runtime_data_dir}/mock-langfuse-traces.jsonl` on `flush()`.
This is what the subsystem test asserts against — "did the platform
emit a trace for this run?" without standing up a real Langfuse server.

We do NOT mirror every Langfuse method (generation, score, event); we
mirror the slice we use. SDK_SURFACE documents the names so drift is
detectable.
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from agentforge.config import settings

SDK_SURFACE: dict[str, list[str]] = {
    "trace": ["name", "user_id", "session_id", "metadata", "tags", "input", "output"],
    "trace.span": ["name", "input", "output", "metadata", "level", "status_message"],
    "span.end": ["output", "metadata", "level", "status_message"],
    "flush": [],
}

# Module-level trace store. The boundary layer hands out a single
# MockLangfuse instance per process (mirroring the real client's
# typical singleton usage); tests can clear via `MockLangfuse.clear()`.
_TRACES: list[dict[str, Any]] = []


class _MockSpan:
    def __init__(self, parent_trace_id: str, name: str, **kwargs: Any) -> None:
        self.id = f"span-{uuid.uuid4().hex[:12]}"
        self.trace_id = parent_trace_id
        self.name = name
        self.start_ts = time.time()
        self.end_ts: float | None = None
        self._payload: dict[str, Any] = {
            "id": self.id,
            "trace_id": parent_trace_id,
            "name": name,
            "input": kwargs.get("input"),
            "metadata": kwargs.get("metadata") or {},
            "level": kwargs.get("level"),
        }

    def end(
        self,
        output: Any = None,
        metadata: dict[str, Any] | None = None,
        level: str | None = None,
        status_message: str | None = None,
        **_extra: Any,
    ) -> None:
        self.end_ts = time.time()
        self._payload.update(
            {
                "output": output,
                "metadata": {**(self._payload.get("metadata") or {}), **(metadata or {})},
                "duration_s": self.end_ts - self.start_ts,
                "level": level or self._payload.get("level"),
                "status_message": status_message,
            }
        )

    def update(self, **kwargs: Any) -> None:
        # Langfuse SDK has `.update()` on spans; we mirror loosely.
        self._payload.update(kwargs)

    def to_dict(self) -> dict[str, Any]:
        return dict(self._payload)


class _MockTrace:
    def __init__(self, **kwargs: Any) -> None:
        self.id = f"trace-{uuid.uuid4().hex[:12]}"
        self._payload: dict[str, Any] = {
            "id": self.id,
            "name": kwargs.get("name"),
            "user_id": kwargs.get("user_id"),
            "session_id": kwargs.get("session_id"),
            "metadata": kwargs.get("metadata") or {},
            "tags": kwargs.get("tags") or [],
            "input": kwargs.get("input"),
            "output": kwargs.get("output"),
            "ts": time.time(),
        }
        self._spans: list[_MockSpan] = []

    def span(
        self,
        name: str,
        input: Any = None,  # noqa: A002 — Langfuse uses `input` as kwarg name
        output: Any = None,
        metadata: dict[str, Any] | None = None,
        level: str | None = None,
        status_message: str | None = None,  # noqa: ARG002
        **_extra: Any,
    ) -> _MockSpan:
        span = _MockSpan(
            parent_trace_id=self.id,
            name=name,
            input=input,
            output=output,
            metadata=metadata,
            level=level,
        )
        self._spans.append(span)
        return span

    def update(self, **kwargs: Any) -> None:
        self._payload.update(kwargs)

    def to_dict(self) -> dict[str, Any]:
        return {**self._payload, "spans": [s.to_dict() for s in self._spans]}


class MockLangfuse:
    """Drop-in for `langfuse.Langfuse` — slice we use only."""

    def __init__(
        self,
        public_key: str | None = None,  # noqa: ARG002
        secret_key: str | None = None,  # noqa: ARG002
        host: str | None = None,  # noqa: ARG002
        **_extra: Any,
    ) -> None:
        # All kwargs accepted, none used. Mock has no transport.
        pass

    def trace(self, **kwargs: Any) -> _MockTrace:
        t = _MockTrace(**kwargs)
        _TRACES.append(t.to_dict() | {"_obj_id": t.id})
        # Return the live object so the caller can attach spans / update.
        return t

    def flush(self) -> None:
        """Write traces to JSONL under runtime_data_dir if any exist.

        Per PRD §5: "can dump traces to JSONL for assertion." The dump
        path is fixed so subsystem tests know where to look.
        """
        if not _TRACES:
            return
        out_dir = Path(settings.runtime_data_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / "mock-langfuse-traces.jsonl"
        with out_path.open("a", encoding="utf-8") as fh:
            for trace in _TRACES:
                fh.write(json.dumps(trace, default=str) + "\n")
        _TRACES.clear()

    def shutdown(self) -> None:
        """Mirror the real client's shutdown — flush then no-op."""
        self.flush()

    @staticmethod
    def get_traces() -> list[dict[str, Any]]:
        """Test helper — returns a copy of in-memory trace state."""
        return [dict(t) for t in _TRACES]

    @staticmethod
    def clear() -> None:
        """Test helper — wipes the in-memory trace buffer."""
        _TRACES.clear()

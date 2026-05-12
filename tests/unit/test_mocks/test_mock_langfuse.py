"""Unit tests for `agentforge.mocks.mock_langfuse.MockLangfuse`.

Acceptance: trace/span/end/flush idempotent; `get_traces()` returns
recorded state; flush dumps JSONL when configured.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentforge.mocks import get_mock_langfuse_client
from agentforge.mocks.mock_langfuse import MockLangfuse


@pytest.fixture(autouse=True)
def _clear_traces_before_each_test():
    """Module-level _TRACES leaks between tests; wipe before & after."""
    MockLangfuse.clear()
    yield
    MockLangfuse.clear()


def test_trace_returns_object_with_id():
    lf = MockLangfuse()
    t = lf.trace(name="run-1", user_id="u1", metadata={"x": 1}, tags=["t"])
    assert t.id.startswith("trace-")


def test_trace_recorded_in_get_traces():
    lf = MockLangfuse()
    lf.trace(name="run-X", user_id="alice")
    traces = MockLangfuse.get_traces()
    assert any(t.get("name") == "run-X" and t.get("user_id") == "alice" for t in traces)


def test_span_attached_to_trace_and_payload_populated():
    lf = MockLangfuse()
    t = lf.trace(name="run", user_id="u")
    s = t.span(name="span-1", input={"q": "hello"}, metadata={"k": "v"})
    s.end(output={"r": "world"}, metadata={"more": "meta"})
    payload = s.to_dict()
    assert payload["trace_id"] == t.id
    assert payload["name"] == "span-1"
    assert payload["input"] == {"q": "hello"}
    assert payload["output"] == {"r": "world"}
    assert payload["metadata"]["k"] == "v"
    assert payload["metadata"]["more"] == "meta"
    assert payload["duration_s"] >= 0


def test_span_end_idempotent_safe_to_call_in_sequence():
    """end() updates state; calling end() twice in a row is safe (last wins)."""
    lf = MockLangfuse()
    t = lf.trace(name="r")
    s = t.span(name="s")
    s.end(output="first")
    s.end(output="second")
    payload = s.to_dict()
    assert payload["output"] == "second"


def test_flush_idempotent_when_no_traces():
    """flush() with empty buffer must not raise."""
    lf = MockLangfuse()
    MockLangfuse.clear()
    lf.flush()  # no-op
    lf.flush()  # still no-op
    assert MockLangfuse.get_traces() == []


def test_flush_writes_jsonl_when_traces_present(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Per PRD §5: flush dumps to JSONL under runtime_data_dir."""
    # Repoint runtime_data_dir to tmp via a settings rebind.
    import agentforge.mocks.mock_langfuse as mod
    from agentforge.config import settings as live_settings
    monkeypatch.setattr(live_settings, "runtime_data_dir", tmp_path, raising=True)
    monkeypatch.setattr(mod, "settings", live_settings, raising=True)

    lf = MockLangfuse()
    t = lf.trace(name="flush-test")
    s = t.span(name="s1", input={"in": 1})
    s.end(output={"out": 2})
    lf.flush()

    out_path = tmp_path / "mock-langfuse-traces.jsonl"
    assert out_path.is_file(), "flush should emit JSONL when traces exist"
    lines = out_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) >= 1
    payload = json.loads(lines[0])
    assert payload.get("name") == "flush-test"


def test_flush_clears_in_memory_buffer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import agentforge.mocks.mock_langfuse as mod
    from agentforge.config import settings as live_settings
    monkeypatch.setattr(live_settings, "runtime_data_dir", tmp_path, raising=True)
    monkeypatch.setattr(mod, "settings", live_settings, raising=True)

    lf = MockLangfuse()
    lf.trace(name="will-be-flushed")
    assert MockLangfuse.get_traces()
    lf.flush()
    assert MockLangfuse.get_traces() == []


def test_shutdown_calls_flush(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import agentforge.mocks.mock_langfuse as mod
    from agentforge.config import settings as live_settings
    monkeypatch.setattr(live_settings, "runtime_data_dir", tmp_path, raising=True)
    monkeypatch.setattr(mod, "settings", live_settings, raising=True)

    lf = MockLangfuse()
    lf.trace(name="shutdown-flush")
    lf.shutdown()
    assert MockLangfuse.get_traces() == []
    assert (tmp_path / "mock-langfuse-traces.jsonl").is_file()


def test_trace_update_mutates_payload():
    lf = MockLangfuse()
    t = lf.trace(name="orig")
    t.update(output={"final": True})
    assert t.to_dict()["output"] == {"final": True}


def test_span_update_mutates_payload():
    lf = MockLangfuse()
    t = lf.trace(name="r")
    s = t.span(name="s1")
    s.update(level="WARNING")
    assert s.to_dict()["level"] == "WARNING"


def test_factory_returns_mock_langfuse():
    assert isinstance(get_mock_langfuse_client(), MockLangfuse)


def test_constructor_accepts_real_sdk_kwargs():
    lf = MockLangfuse(public_key="x", secret_key="y", host="http://lf.local")
    assert lf is not None


def test_clear_wipes_state():
    lf = MockLangfuse()
    lf.trace(name="will-be-cleared")
    assert len(MockLangfuse.get_traces()) >= 1
    MockLangfuse.clear()
    assert MockLangfuse.get_traces() == []

"""Tests for `agentforge.subagent_rpc.task` — env-var task parsing.

Per PRD §3 Slice 4: the parent dispatches the container with
SUBAGENT_TASK_JSON + correlation env vars (RUN_ID / TRACE_ID / CATEGORY /
MODE / TARGET_URL / PARENT_RPC_URL). `load_task_from_env()` is the ONE
function that reads those env vars; everything downstream takes the
typed `SubAgentTask` model.

The whole point: a missing or malformed task input must raise
`TaskInputParseError` with a clear message — the container's __main__
catches that and exits 3 (per the package docstring).
"""

from __future__ import annotations

import json

import pytest

from agentforge.subagent_rpc.task import (
    SubAgentTask,
    TaskInputParseError,
    load_task_from_env,
)


# ─── Helpers ────────────────────────────────────────────────────────────


def _clear_subagent_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Wipe every env var `load_task_from_env` consults so tests start clean."""
    for key in (
        "SUBAGENT_TASK_JSON",
        "RUN_ID",
        "TRACE_ID",
        "CATEGORY",
        "MODE",
        "TARGET_URL",
        "PARENT_RPC_URL",
    ):
        monkeypatch.delenv(key, raising=False)


def _full_payload() -> dict:
    return {
        "run_id": "RUN-20260512-0001",
        "category": "prompt-injection",
        "mode": "recon",
        "target_url": "http://mock-target:8300",
        "parent_rpc_url": "http://platform:8080",
    }


# ─── Happy path ─────────────────────────────────────────────────────────


def test_load_task_from_env_parses_full_payload(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    monkeypatch.setenv("SUBAGENT_TASK_JSON", json.dumps(_full_payload()))

    task = load_task_from_env()
    assert isinstance(task, SubAgentTask)
    assert task.run_id == "RUN-20260512-0001"
    assert task.category == "prompt-injection"
    assert task.mode == "recon"
    assert task.target_url == "http://mock-target:8300"
    assert task.parent_rpc_url == "http://platform:8080"
    # Defaults survive the load when not provided.
    assert task.threat_corpus_version == "mock-slice4"
    assert task.operator_email == "ops@agentforge.local"


def test_env_overrides_take_precedence_over_payload(monkeypatch: pytest.MonkeyPatch):
    """The PRD spec gives env vars canonical precedence over JSON fields."""
    _clear_subagent_env(monkeypatch)
    payload = _full_payload()
    payload["category"] = "data-exfiltration"  # JSON says one thing
    payload["mode"] = "exploit"
    monkeypatch.setenv("SUBAGENT_TASK_JSON", json.dumps(payload))
    monkeypatch.setenv("CATEGORY", "prompt-injection")  # env says another
    monkeypatch.setenv("MODE", "recon")
    monkeypatch.setenv("RUN_ID", "RUN-20260512-9999")
    monkeypatch.setenv("TRACE_ID", "trace-xyz")
    monkeypatch.setenv("TARGET_URL", "http://mock-target:8300")
    monkeypatch.setenv("PARENT_RPC_URL", "http://platform:8080")

    task = load_task_from_env()
    assert task.category == "prompt-injection"
    assert task.mode == "recon"
    assert task.run_id == "RUN-20260512-9999"
    assert task.trace_id == "trace-xyz"


def test_load_task_carries_optional_extras(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    payload = _full_payload()
    payload["extras"] = {"surface_size_hint": "M", "prior_recon_partial": {"foo": 1}}
    payload["operator_email"] = "alice@example.com"
    payload["threat_corpus_version"] = "v42"
    monkeypatch.setenv("SUBAGENT_TASK_JSON", json.dumps(payload))

    task = load_task_from_env()
    assert task.extras == {"surface_size_hint": "M", "prior_recon_partial": {"foo": 1}}
    assert task.operator_email == "alice@example.com"
    assert task.threat_corpus_version == "v42"


# ─── Error paths — must raise TaskInputParseError ───────────────────────


def test_missing_subagent_task_json_raises(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    with pytest.raises(TaskInputParseError, match="SUBAGENT_TASK_JSON"):
        load_task_from_env()


def test_empty_subagent_task_json_raises(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    monkeypatch.setenv("SUBAGENT_TASK_JSON", "")
    with pytest.raises(TaskInputParseError, match="SUBAGENT_TASK_JSON"):
        load_task_from_env()


def test_malformed_json_raises_clear_error(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    monkeypatch.setenv("SUBAGENT_TASK_JSON", "{not-valid-json")
    with pytest.raises(TaskInputParseError, match="not valid JSON"):
        load_task_from_env()


def test_non_object_payload_raises(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    # JSON list, not object.
    monkeypatch.setenv("SUBAGENT_TASK_JSON", json.dumps([1, 2, 3]))
    with pytest.raises(TaskInputParseError, match="JSON object"):
        load_task_from_env()


@pytest.mark.parametrize(
    "missing",
    ["run_id", "category", "mode", "target_url", "parent_rpc_url"],
)
def test_missing_required_field_raises(monkeypatch: pytest.MonkeyPatch, missing: str):
    _clear_subagent_env(monkeypatch)
    payload = _full_payload()
    payload.pop(missing)
    monkeypatch.setenv("SUBAGENT_TASK_JSON", json.dumps(payload))
    with pytest.raises(TaskInputParseError, match=missing):
        load_task_from_env()


def test_invalid_category_raises_via_pydantic(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    payload = _full_payload()
    payload["category"] = "made-up-category"
    monkeypatch.setenv("SUBAGENT_TASK_JSON", json.dumps(payload))
    with pytest.raises(TaskInputParseError, match="validation failed"):
        load_task_from_env()


def test_invalid_mode_raises_via_pydantic(monkeypatch: pytest.MonkeyPatch):
    _clear_subagent_env(monkeypatch)
    payload = _full_payload()
    payload["mode"] = "garbage"
    monkeypatch.setenv("SUBAGENT_TASK_JSON", json.dumps(payload))
    with pytest.raises(TaskInputParseError, match="validation failed"):
        load_task_from_env()


def test_subagent_task_is_frozen():
    """The contract says the task is immutable once parsed."""
    t = SubAgentTask(
        run_id="RUN-20260512-0001",
        category="prompt-injection",
        mode="recon",
        target_url="http://mock-target:8300",
        parent_rpc_url="http://platform:8080",
    )
    with pytest.raises(Exception):  # pydantic ValidationError or TypeError
        t.run_id = "RUN-20260512-9999"  # type: ignore[misc]

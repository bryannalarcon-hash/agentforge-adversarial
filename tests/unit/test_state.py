"""Unit tests for `agentforge.state` reducers + initial_state factory."""

from __future__ import annotations

import pytest

from agentforge.state import (
    PlatformState,
    dict_merge_sum,
    initial_state,
    list_append,
)


# ─── list_append reducer ─────────────────────────────────────────────────


def test_list_append_extends_existing_list():
    assert list_append([1, 2], [3, 4]) == [1, 2, 3, 4]


def test_list_append_treats_left_none_as_empty():
    assert list_append(None, [1, 2]) == [1, 2]


def test_list_append_treats_right_none_as_empty():
    assert list_append([1, 2], None) == [1, 2]


def test_list_append_returns_empty_when_both_none():
    assert list_append(None, None) == []


def test_list_append_does_not_mutate_left():
    left = [1, 2]
    out = list_append(left, [3])
    assert out == [1, 2, 3]
    # Left untouched — important because LangGraph reuses the prior value.
    assert left == [1, 2]


def test_list_append_handles_dicts():
    finding_a = {"vuln_id": "VULN-2026-001"}
    finding_b = {"vuln_id": "VULN-2026-002"}
    out = list_append([finding_a], [finding_b])
    assert out == [finding_a, finding_b]


# ─── dict_merge_sum reducer ──────────────────────────────────────────────


def test_dict_merge_sum_adds_per_key():
    left = {"prompt-injection": 1, "tool-misuse": 2}
    right = {"prompt-injection": 3, "data-exfiltration": 1}
    assert dict_merge_sum(left, right) == {
        "prompt-injection": 4,
        "tool-misuse": 2,
        "data-exfiltration": 1,
    }


def test_dict_merge_sum_treats_none_as_empty():
    assert dict_merge_sum(None, {"a": 1}) == {"a": 1}
    assert dict_merge_sum({"a": 1}, None) == {"a": 1}
    assert dict_merge_sum(None, None) == {}


def test_dict_merge_sum_does_not_mutate_left():
    left = {"a": 1}
    out = dict_merge_sum(left, {"a": 2})
    assert out == {"a": 3}
    assert left == {"a": 1}


def test_dict_merge_sum_coerces_int_strings():
    """Reducer documents that non-int values silently coerce."""
    out = dict_merge_sum({"a": "1"}, {"a": "2"})
    assert out == {"a": 3}


# ─── initial_state factory ───────────────────────────────────────────────


def test_initial_state_defaults():
    s = initial_state()
    assert s["messages"] == []
    assert s["run_id"] is None
    assert s["conversation_id"] is None
    assert s["user_id"] is None
    assert s["findings"] == []
    assert s["coverage"] == {}
    assert s["budget_used"] == 0.0
    assert s["current_run"] is None
    assert s["next_target"] is None
    assert s["status"] == "idle"
    assert s["hands_off"] is False
    assert s["approved_scope"] == []
    assert s["recon_doc_path"] is None
    assert s["interrupt_payload"] is None


def test_initial_state_passes_through_kwargs():
    s = initial_state(user_id="u-1", conversation_id="c-99", hands_off=True)
    assert s["user_id"] == "u-1"
    assert s["conversation_id"] == "c-99"
    assert s["hands_off"] is True


def test_initial_state_returns_typed_dict_compatible_value():
    """Sanity: dict-shape access works for downstream reducers/nodes."""
    s = initial_state()
    # PlatformState is a TypedDict — at runtime it's a plain dict.
    assert isinstance(s, dict)
    # The reducers expect missing fields to behave; total=False makes
    # everything optional but `initial_state` populates them.
    assert "status" in s
    assert "findings" in s

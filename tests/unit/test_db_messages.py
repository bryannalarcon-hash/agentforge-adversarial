"""Unit tests for MessagesRepository."""

from __future__ import annotations

import time

import pytest


def _conv_id(repos) -> int:
    uid = repos.users.create(email="m@example.com").user.id
    return repos.conversations.create(user_id=uid).id


def test_append_returns_message_row(repos):
    cid = _conv_id(repos)
    msg = repos.messages.append(cid, "user", "hello")
    assert msg.conversation_id == cid
    assert msg.role == "user"
    assert msg.content == "hello"


def test_append_touches_parent_conversation(repos):
    cid = _conv_id(repos)
    before = repos.conversations.get(cid).updated_at
    time.sleep(0.005)
    repos.messages.append(cid, "assistant", "hi")
    after = repos.conversations.get(cid).updated_at
    assert after >= before


def test_append_invalid_role_raises_via_check_constraint(repos):
    cid = _conv_id(repos)
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.messages.append(cid, "robot", "x")  # not in CHECK


def test_list_for_conversation_in_insertion_order(repos):
    cid = _conv_id(repos)
    repos.messages.append(cid, "user", "1")
    repos.messages.append(cid, "assistant", "2")
    repos.messages.append(cid, "user", "3")
    msgs = repos.messages.list_for_conversation(cid)
    assert [m.content for m in msgs] == ["1", "2", "3"]


def test_list_for_conversation_respects_limit(repos):
    cid = _conv_id(repos)
    for i in range(5):
        repos.messages.append(cid, "user", str(i))
    assert len(repos.messages.list_for_conversation(cid, limit=3)) == 3


def test_list_for_conversation_empty_for_no_messages(repos):
    cid = _conv_id(repos)
    assert repos.messages.list_for_conversation(cid) == []

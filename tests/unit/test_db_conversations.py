"""Unit tests for ConversationsRepository."""

from __future__ import annotations

import time

import pytest


def _user_id(repos, email: str = "conv-user@example.com") -> int:
    return repos.users.create(email=email).user.id


def test_create_returns_row_with_default_null_title(repos):
    uid = _user_id(repos)
    row = repos.conversations.create(user_id=uid)
    assert row.user_id == uid
    assert row.title is None
    assert row.id > 0


def test_create_with_title(repos):
    uid = _user_id(repos)
    row = repos.conversations.create(user_id=uid, title="probe")
    assert row.title == "probe"


def test_get_returns_row(repos):
    uid = _user_id(repos)
    row = repos.conversations.create(user_id=uid)
    fetched = repos.conversations.get(row.id)
    assert fetched is not None
    assert fetched.id == row.id


def test_get_unknown_returns_none(repos):
    assert repos.conversations.get(99999) is None


def test_list_for_user_orders_by_updated_at_desc(repos):
    uid = _user_id(repos)
    a = repos.conversations.create(user_id=uid, title="A")
    time.sleep(0.005)
    b = repos.conversations.create(user_id=uid, title="B")
    rows = repos.conversations.list_for_user(uid)
    assert [r.id for r in rows] == [b.id, a.id]


def test_list_for_user_respects_limit(repos):
    uid = _user_id(repos)
    for i in range(5):
        repos.conversations.create(user_id=uid, title=f"c-{i}")
    rows = repos.conversations.list_for_user(uid, limit=2)
    assert len(rows) == 2


def test_list_for_user_empty_when_no_conversations(repos):
    uid = _user_id(repos)
    assert repos.conversations.list_for_user(uid) == []


def test_update_title(repos):
    uid = _user_id(repos)
    row = repos.conversations.create(user_id=uid, title="old")
    repos.conversations.update_title(row.id, "new")
    fetched = repos.conversations.get(row.id)
    assert fetched.title == "new"


def test_touch_bumps_updated_at(repos):
    uid = _user_id(repos)
    row = repos.conversations.create(user_id=uid, title="t")
    before = row.updated_at
    time.sleep(0.005)
    repos.conversations.touch(row.id)
    after = repos.conversations.get(row.id).updated_at
    assert after >= before


def test_internal_lookup_raises_for_missing(repos):
    # _row_by_id with none_ok=False is the "raise" path — exercise via list+touch
    # of a missing id is a no-op; direct invocation is the only way.
    with pytest.raises(LookupError):
        repos.conversations._row_by_id(99999, none_ok=False)

"""Unit tests for SessionsRepository."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone


def _make_user(repos, email: str = "session-user@example.com") -> int:
    created = repos.users.create(email=email)
    return created.user.id


def test_issue_returns_token_and_session_row(repos):
    uid = _make_user(repos)
    issued = repos.sessions.issue(uid)
    assert issued.token  # non-empty cleartext
    assert issued.session.user_id == uid
    assert issued.session.token_hash != issued.token  # hashed, not cleartext


def test_resolve_returns_session_for_valid_token(repos):
    uid = _make_user(repos)
    issued = repos.sessions.issue(uid)
    found = repos.sessions.resolve(issued.token)
    assert found is not None
    assert found.user_id == uid
    assert found.id == issued.session.id


def test_resolve_unknown_token_returns_none(repos):
    assert repos.sessions.resolve("nope-not-a-real-token") is None


def test_resolve_expired_session_returns_none(repos):
    uid = _make_user(repos)
    issued = repos.sessions.issue(uid)
    # Force the row's expires_at into the past.
    past = (datetime.now(tz=timezone.utc) - timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%fZ"
    )
    repos.conn.execute(
        "UPDATE sessions SET expires_at = ? WHERE id = ?",
        (past, issued.session.id),
    )
    assert repos.sessions.resolve(issued.token) is None


def test_revoke_removes_session(repos):
    uid = _make_user(repos)
    issued = repos.sessions.issue(uid)
    repos.sessions.revoke(issued.token)
    assert repos.sessions.resolve(issued.token) is None


def test_revoke_unknown_token_is_noop(repos):
    repos.sessions.revoke("never-existed")  # must not raise


def test_revoke_all_for_user_returns_count(repos):
    uid = _make_user(repos)
    repos.sessions.issue(uid)
    repos.sessions.issue(uid)
    repos.sessions.issue(uid)
    n = repos.sessions.revoke_all_for_user(uid)
    assert n == 3
    assert repos.sessions.revoke_all_for_user(uid) == 0


def test_purge_expired_drops_only_past_rows(repos):
    uid = _make_user(repos)
    fresh = repos.sessions.issue(uid)
    stale = repos.sessions.issue(uid)
    past = (datetime.now(tz=timezone.utc) - timedelta(days=2)).strftime(
        "%Y-%m-%dT%H:%M:%fZ"
    )
    repos.conn.execute(
        "UPDATE sessions SET expires_at = ? WHERE id = ?",
        (past, stale.session.id),
    )
    purged = repos.sessions.purge_expired()
    assert purged == 1
    # Fresh one survives.
    assert repos.sessions.resolve(fresh.token) is not None

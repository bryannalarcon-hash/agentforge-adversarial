"""Unit tests for UsersRepository."""

from __future__ import annotations

import pytest


def test_create_returns_temp_password_and_user_row(repos):
    created = repos.users.create(email="alice@example.com", role="admin")
    assert created.user.email == "alice@example.com"
    assert created.user.role == "admin"
    assert created.user.id > 0
    assert isinstance(created.temp_password, str)
    assert len(created.temp_password) >= 20  # token_urlsafe(20)


def test_create_lowercases_and_strips_email(repos):
    created = repos.users.create(email="  Bob@Example.COM  ")
    assert created.user.email == "bob@example.com"


def test_create_default_role_is_member(repos):
    created = repos.users.create(email="cara@example.com")
    assert created.user.role == "member"


def test_create_duplicate_email_raises(repos):
    repos.users.create(email="dan@example.com")
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.users.create(email="dan@example.com")


def test_get_by_email_returns_row(repos):
    repos.users.create(email="erin@example.com", role="admin")
    row = repos.users.get_by_email("ERIN@example.com")
    assert row is not None
    assert row.email == "erin@example.com"
    assert row.role == "admin"


def test_get_by_email_returns_none_for_missing(repos):
    assert repos.users.get_by_email("missing@example.com") is None


def test_verify_credentials_returns_user_on_match(repos):
    created = repos.users.create(email="frank@example.com")
    row = repos.users.verify_credentials("frank@example.com", created.temp_password)
    assert row is not None
    assert row.email == "frank@example.com"


def test_verify_credentials_wrong_password_returns_none(repos):
    repos.users.create(email="ginny@example.com")
    assert repos.users.verify_credentials("ginny@example.com", "wrong") is None


def test_verify_credentials_unknown_email_returns_none(repos):
    assert repos.users.verify_credentials("nobody@example.com", "x") is None


def test_rotate_password_returns_new_password_and_invalidates_old(repos):
    created = repos.users.create(email="hank@example.com")
    old_pw = created.temp_password
    new_pw = repos.users.rotate_password("hank@example.com")
    assert new_pw != old_pw
    # Old password should no longer authenticate.
    assert repos.users.verify_credentials("hank@example.com", old_pw) is None
    # New one should.
    assert repos.users.verify_credentials("hank@example.com", new_pw) is not None


def test_rotate_password_unknown_email_raises_lookup_error(repos):
    with pytest.raises(LookupError):
        repos.users.rotate_password("nobody@example.com")


def test_password_hash_is_not_cleartext(repos):
    """Defense-in-depth: scrypt_hash column must not contain the password."""
    created = repos.users.create(email="ian@example.com")
    row = repos.conn.execute(
        "SELECT scrypt_hash FROM users WHERE email = ?", ("ian@example.com",)
    ).fetchone()
    assert created.temp_password not in row["scrypt_hash"]
    assert row["scrypt_hash"].startswith("scrypt$")


def test_verify_credentials_handles_malformed_hash(repos):
    """Malformed stored hash returns None, doesn't raise."""
    repos.conn.execute(
        "INSERT INTO users (email, scrypt_hash, role) VALUES (?, ?, ?)",
        ("malformed@example.com", "not-a-real-hash", "member"),
    )
    assert repos.users.verify_credentials("malformed@example.com", "anything") is None


def test_close_is_safe_when_external_conn(repos):
    # repos.users was constructed with an external conn → close is a no-op.
    repos.users.close()
    # Connection should still be usable.
    repos.users.get_by_email("anyone@example.com")

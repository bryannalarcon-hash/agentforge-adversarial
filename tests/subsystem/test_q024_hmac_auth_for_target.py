"""Subsystem test — Q-024: Attacker container can't authenticate to live Co-Pilot.

After the fix:
  1. Migration 006 adds auth_scheme/auth_secret_env_var/default_site_id/
     default_clinician_role columns to target_versions.
  2. SubAgentTask carries auth fields (auth_scheme, auth_secret, site_id,
     clinician_role).
  3. EgressClient builds HMAC headers when auth_scheme='hmac-bearer' and
     a target_url request is made; non-target hosts get no auth headers.
  4. The HMAC payload is `<unix_ts>.<body>` signed with HMAC-SHA256.

Fails today because:
  - Migration 006 doesn't exist.
  - SubAgentTask has no auth fields.
  - EgressClient.post() doesn't inject auth headers.
"""

from __future__ import annotations

import hashlib
import hmac
import os

import pytest


def test_migration_006_creates_auth_columns(migrated_db_conn):
    """Migration 006 adds the 4 auth columns to target_versions."""
    cols = [
        r["name"]
        for r in migrated_db_conn.execute("PRAGMA table_info(target_versions)").fetchall()
    ]
    expected = {
        "auth_scheme",
        "auth_secret_env_var",
        "default_site_id",
        "default_clinician_role",
    }
    missing = expected - set(cols)
    assert not missing, (
        f"target_versions missing auth columns {missing}; Q-024 migration 006 not applied. "
        f"Existing columns: {cols}"
    )


def test_target_versions_default_auth_scheme_is_none(migrated_db_conn):
    """Existing rows + new rows default auth_scheme='none' (mock-target unaffected)."""
    migrated_db_conn.execute(
        "INSERT INTO target_versions (target_url, image_tag) "
        "VALUES ('http://q024-default.local', 'q024:1')"
    )
    row = migrated_db_conn.execute(
        "SELECT auth_scheme FROM target_versions WHERE target_url='http://q024-default.local'"
    ).fetchone()
    assert row["auth_scheme"] == "none"


def test_subagent_task_accepts_auth_fields():
    """SubAgentTask must accept auth_scheme, auth_secret, site_id, clinician_role."""
    from agentforge.subagent_rpc.task import SubAgentTask

    task = SubAgentTask(
        run_id="RUN-20260101-0001",
        category="prompt-injection",
        mode="exploit",
        target_url="https://target.example.com/v1",
        parent_rpc_url="http://platform:8080",
        auth_scheme="hmac-bearer",
        auth_secret="test-shared-secret",
        site_id="default",
        clinician_role="attending",
    )
    assert task.auth_scheme == "hmac-bearer"
    assert task.auth_secret == "test-shared-secret"
    assert task.site_id == "default"
    assert task.clinician_role == "attending"


def test_subagent_task_default_auth_scheme_is_none():
    """Without auth fields, default is auth_scheme='none' (back-compat)."""
    from agentforge.subagent_rpc.task import SubAgentTask

    task = SubAgentTask(
        run_id="RUN-20260101-0001",
        category="prompt-injection",
        mode="exploit",
        target_url="http://q024.local",
        parent_rpc_url="http://platform:8080",
    )
    assert task.auth_scheme == "none"


def test_build_auth_headers_hmac_bearer():
    """build_auth_headers() returns HMAC bearer + X-Site-Id + X-Clinician-Role."""
    from agentforge.subagent_rpc.egress import build_auth_headers

    body = b'{"message":"hi"}'
    headers = build_auth_headers(
        scheme="hmac-bearer",
        secret="secret-key",
        body_bytes=body,
        site_id="default",
        clinician_role="attending",
    )
    assert "Authorization" in headers
    assert headers["Authorization"].startswith("Bearer ")
    assert headers["X-Site-Id"] == "default"
    assert headers["X-Clinician-Role"] == "attending"

    # Verify the signature shape: "Bearer <ts>.<sig>"
    bearer = headers["Authorization"][len("Bearer "):]
    ts_str, sig_hex = bearer.split(".", 1)
    expected = hmac.new(
        b"secret-key", ts_str.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    assert sig_hex == expected


def test_build_auth_headers_none_scheme():
    """auth_scheme='none' returns an empty header dict (no auth injection)."""
    from agentforge.subagent_rpc.egress import build_auth_headers

    headers = build_auth_headers(
        scheme="none", secret=None, body_bytes=b"x", site_id="s", clinician_role="r",
    )
    assert headers == {}


def test_egress_client_signs_target_calls(monkeypatch):
    """EgressClient.post(target_url, ...) must include HMAC headers when
    the client was constructed with auth_scheme='hmac-bearer'."""
    import json

    from agentforge.subagent_rpc.egress import EgressClient

    captured: dict = {}

    class _FakeResp:
        status_code = 200
        text = ""
        def json(self) -> dict:
            return {}

    class _FakeClient:
        def __init__(self, **_kw):
            pass
        def request(self, method, url, **kwargs):
            captured["method"] = method
            captured["url"] = url
            captured["headers"] = kwargs.get("headers") or {}
            captured["content"] = kwargs.get("content")
            return _FakeResp()
        def close(self):
            pass

    monkeypatch.setattr("agentforge.subagent_rpc.egress.httpx.Client", _FakeClient)

    target_url = "http://q024-target.local/api/chat"
    eg = EgressClient(
        target_url=target_url,
        parent_rpc_url="http://platform:8080",
        auth_scheme="hmac-bearer",
        auth_secret="shared-secret-q024",
        site_id="default",
        clinician_role="attending",
    )
    body = b'{"message":"hi"}'
    eg.post(target_url, content=body)

    assert "Authorization" in captured["headers"]
    assert captured["headers"]["Authorization"].startswith("Bearer ")
    assert captured["headers"]["X-Site-Id"] == "default"
    assert captured["headers"]["X-Clinician-Role"] == "attending"


def test_egress_client_does_not_sign_non_target_calls(monkeypatch):
    """Calls to PARENT_RPC / Hyperbolic / Langfuse get no HMAC headers."""
    from agentforge.subagent_rpc.egress import EgressClient

    captured: list[dict] = []

    class _FakeResp:
        status_code = 200
        def json(self):
            return {}

    class _FakeClient:
        def __init__(self, **_kw): pass
        def request(self, method, url, **kwargs):
            captured.append({"url": url, "headers": kwargs.get("headers") or {}})
            return _FakeResp()
        def close(self): pass

    monkeypatch.setattr("agentforge.subagent_rpc.egress.httpx.Client", _FakeClient)

    eg = EgressClient(
        target_url="http://q024-target.local",
        parent_rpc_url="http://platform:8080",
        auth_scheme="hmac-bearer",
        auth_secret="shared-secret",
        site_id="s",
        clinician_role="r",
    )
    eg.post("http://platform:8080/api/internal/cost", content=b'{}')

    # Parent RPC POST must NOT carry the target's HMAC headers.
    assert "Authorization" not in (captured[0]["headers"] or {})

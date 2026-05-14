"""Subsystem test — Q-019: deploy webhook endpoint + HMAC validation.

USERS.md UC-2: when the Co-Pilot deploys a new version, the platform
automatically runs the frozen regression suite. Today no webhook exists.

Tests the webhook endpoint:
  1. POST /api/webhooks/deploy with valid HMAC → 202 + run_id.
  2. POST without/invalid signature → 401.
  3. Same deploy_event_id twice → both return the same run_id (idempotent).

Fails today because the endpoint doesn't exist.
"""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


_TEST_SECRET = "test-deploy-webhook-secret-for-q019"


@pytest.fixture
def client(migrated_db_conn, monkeypatch):
    # Q-008: webhook now reads settings.deploy_webhook_secret (Pydantic field).
    # Reload settings + propagate to all loaded modules so the env override sticks.
    monkeypatch.setenv("DEPLOY_WEBHOOK_SECRET", _TEST_SECRET)
    import agentforge.config as cfg_mod
    import sys
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _seed_target(repos, url: str = "http://q019.local"):
    if repos.target_versions.get_active(url) is None:
        repos.target_versions.add(target_url=url, image_tag="q019:1")


def _signed(body_dict: dict) -> tuple[str, dict]:
    """Return (signature_header, body_dict_as_json_string) for the webhook."""
    body_str = json.dumps(body_dict, sort_keys=True)
    sig = hmac.new(
        _TEST_SECRET.encode("utf-8"),
        body_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={sig}", body_str


def test_deploy_webhook_rejects_missing_signature(client, repos):
    _seed_target(repos)
    body = {
        "target_url": "http://q019.local",
        "image_tag": "q019:2",
        "deploy_event_id": "deploy-001",
        "deployed_at": "2026-05-14T12:00:00.000Z",
    }
    resp = client.post("/api/webhooks/deploy", json=body)
    assert resp.status_code == 401, (
        f"Expected 401 without signature, got {resp.status_code}: {resp.text}"
    )


def test_deploy_webhook_rejects_invalid_signature(client, repos):
    _seed_target(repos)
    body = {
        "target_url": "http://q019.local",
        "image_tag": "q019:2",
        "deploy_event_id": "deploy-002",
        "deployed_at": "2026-05-14T12:00:00.000Z",
    }
    resp = client.post(
        "/api/webhooks/deploy",
        json=body,
        headers={"X-Signature": "sha256=invalid-signature-hash"},
    )
    assert resp.status_code == 401


def test_deploy_webhook_accepts_valid_signature(client, repos, migrated_db_conn):
    _seed_target(repos)
    body = {
        "target_url": "http://q019.local",
        "image_tag": "q019:2",
        "deploy_event_id": "deploy-003",
        "deployed_at": "2026-05-14T12:00:00.000Z",
    }
    sig, body_str = _signed(body)
    resp = client.post(
        "/api/webhooks/deploy",
        content=body_str,
        headers={
            "X-Signature": sig,
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 202, f"Expected 202, got {resp.status_code}: {resp.text}"
    payload = resp.json()
    assert "run_id" in payload
    assert payload["run_id"].startswith("RUN-")


def test_deploy_webhook_is_idempotent_on_event_id(client, repos, migrated_db_conn):
    """Same deploy_event_id arriving twice → both return same run_id, only one row."""
    _seed_target(repos)
    body = {
        "target_url": "http://q019.local",
        "image_tag": "q019:2",
        "deploy_event_id": "deploy-004",
        "deployed_at": "2026-05-14T12:00:00.000Z",
    }
    sig, body_str = _signed(body)

    resp1 = client.post(
        "/api/webhooks/deploy", content=body_str,
        headers={"X-Signature": sig, "Content-Type": "application/json"},
    )
    assert resp1.status_code == 202
    run_id_1 = resp1.json()["run_id"]

    resp2 = client.post(
        "/api/webhooks/deploy", content=body_str,
        headers={"X-Signature": sig, "Content-Type": "application/json"},
    )
    assert resp2.status_code == 202
    run_id_2 = resp2.json()["run_id"]

    assert run_id_1 == run_id_2, (
        f"Idempotency failed: first={run_id_1!r}, second={run_id_2!r}"
    )


def test_deploy_webhook_rejects_unknown_target(client, repos):
    """Unknown target_url should return 400."""
    body = {
        "target_url": "http://nonexistent.invalid",
        "image_tag": "x:1",
        "deploy_event_id": "deploy-005",
        "deployed_at": "2026-05-14T12:00:00.000Z",
    }
    sig, body_str = _signed(body)
    resp = client.post(
        "/api/webhooks/deploy", content=body_str,
        headers={"X-Signature": sig, "Content-Type": "application/json"},
    )
    assert resp.status_code == 400

"""Subsystem test — Q-004: initial pending→recon transition silently swallows failures.

The `except Exception: pass` in server.py start-investigation swallows ALL
exceptions from `runs_repo.transition(run_id, "recon")`. After the fix,
only `InvalidTransition` should be caught (idempotent re-entry); everything
else must propagate and cause the endpoint to return 500.

Test strategy: patch `RunsRepository.transition` to raise `ValueError` (not
`InvalidTransition`), then POST to start-investigation, and assert 500.

Fails today because the endpoint returns 202 regardless.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    # raise_server_exceptions=False: return 500 response instead of re-raising.
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _seed_db(repos):
    """Seed the minimal rows needed for start-investigation to reach the transition call."""
    if repos.users.get_by_email("q004@example.com") is None:
        repos.users.create(email="q004@example.com")
    uid = repos.users.get_by_email("q004@example.com").id
    conv = repos.conversations.create(user_id=uid)
    if repos.target_versions.get_active("http://q004.local") is None:
        repos.target_versions.add(target_url="http://q004.local", image_tag="q004:1")
    return conv.id


def test_non_invalid_transition_exc_propagates_to_500(client, repos):
    """A ValueError from transition() must NOT be swallowed — endpoint returns 500."""
    conv_id = _seed_db(repos)

    original_transition = None

    def _boom(self, run_id, new_status, **kwargs):
        if new_status == "recon":
            raise ValueError("simulated DB lock — not an InvalidTransition")
        if original_transition is not None:
            return original_transition(self, run_id, new_status, **kwargs)

    with patch("agentforge.db.runs.RunsRepository.transition", _boom):
        resp = client.post(
            f"/api/conversations/{conv_id}/start-investigation",
            json={
                "target_url": "http://q004.local",
                "scope": ["prompt-injection"],
                "hands_off": True,
            },
            headers={"X-User-Id": "q004@example.com"},
        )

    # After the fix, ValueError must propagate → 500.
    # Today the server swallows it and returns 202 — so this assertion FAILS now.
    assert resp.status_code == 500, (
        f"Expected 500 (propagated ValueError) but got {resp.status_code}. "
        "The `except Exception: pass` is still swallowing the error."
    )


def test_invalid_transition_is_still_caught(client, repos):
    """InvalidTransition (idempotent re-entry) must still be swallowed → 202.

    This is the legitimate case: the run was already moved past pending by a
    concurrent request; the endpoint should succeed anyway.
    """
    from agentforge.db.runs import InvalidTransition as IT

    conv_id = _seed_db(repos)

    def _already_past(self, run_id, new_status, **kwargs):
        if new_status == "recon":
            raise IT("already past pending — idempotent re-entry")
        # For any other status, don't interfere (this test doesn't exercise them).

    with patch("agentforge.db.runs.RunsRepository.transition", _already_past):
        # We also need to prevent the background graph from actually running.
        with patch("asyncio.create_task"):
            resp = client.post(
                f"/api/conversations/{conv_id}/start-investigation",
                json={
                    "target_url": "http://q004.local",
                    "scope": ["prompt-injection"],
                    "hands_off": True,
                },
                headers={"X-User-Id": "q004@example.com"},
            )

    assert resp.status_code == 202, (
        f"InvalidTransition should be swallowed (idempotent re-entry) → 202, "
        f"got {resp.status_code}"
    )

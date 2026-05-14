"""Subsystem test — Q-026: start-investigation accepts ad-hoc target URLs.

Today `/api/conversations/{id}/start-investigation` returns 400 `unknown_target`
when `target_url` is not present in `target_versions` (`rpc/server.py:1722`).
After Q-026, unknown URLs are inline-registered with `auth_scheme='none'` and
`image_tag='ad-hoc-<YYYY-MM-DD>'`, then the run proceeds.

  1. POST with a fresh URL → 202 + new target_versions row created.
  2. POST again with the same URL → no duplicate; existing row reused.
  3. POST with a `javascript:` or `file:` URL → 400 (bad-scheme guard).
"""

from __future__ import annotations

from datetime import date

import pytest
from fastapi.testclient import TestClient

from agentforge.rpc.server import build_app


@pytest.fixture
def client(migrated_db_conn):
    app = build_app()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def _seed_user_and_conv(repos) -> int:
    if repos.users.get_by_email("q026@example.com") is None:
        repos.users.create(email="q026@example.com")
    uid = repos.users.get_by_email("q026@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    return convs[0].id if convs else repos.conversations.create(user_id=uid).id


def test_unknown_url_is_inline_registered(client, repos, monkeypatch):
    """An unregistered HTTP URL should auto-register and start the run."""
    # The graph spawn happens via asyncio; stub it so the test doesn't depend
    # on real LLM clients / docker / etc.
    import agentforge.rpc.server as srv_mod

    async def _fake_run_graph() -> None:
        return None

    # Patch out the background graph task — replace asyncio.create_task with a no-op
    # so we don't actually invoke build_graph.
    real_create = __import__("asyncio").create_task

    def _noop_create(coro, **kwargs):
        # Close the coroutine to silence "was never awaited" warnings.
        coro.close()
        class _Task:
            def cancel(self): pass
            def done(self): return True
            def add_done_callback(self, *a, **kw): pass
        return _Task()

    monkeypatch.setattr("asyncio.create_task", _noop_create)

    cid = _seed_user_and_conv(repos)

    fresh_url = "http://q026-adhoc.local:9999"
    # Sanity: not registered today.
    assert repos.target_versions.get_active(fresh_url) is None

    resp = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q026@example.com"},
        json={
            "target_url": fresh_url,
            "scope": ["prompt-injection"],
            "hands_off": True,
        },
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["run_id"].startswith("RUN-"), body

    # Inline-registration should have happened.
    row = repos.target_versions.get_active(fresh_url)
    assert row is not None, "target_versions row should be inline-created"
    assert row.auth_scheme == "none"
    assert row.image_tag.startswith("ad-hoc-")
    assert date.today().isoformat() in row.image_tag


def test_repeat_post_does_not_duplicate(client, repos, monkeypatch):
    def _noop_create(coro, **kwargs):
        coro.close()
        class _Task:
            def cancel(self): pass
            def done(self): return True
            def add_done_callback(self, *a, **kw): pass
        return _Task()

    monkeypatch.setattr("asyncio.create_task", _noop_create)

    cid = _seed_user_and_conv(repos)

    url = "http://q026-repeat.local:9999"
    # First POST
    r1 = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q026@example.com"},
        json={"target_url": url, "scope": ["prompt-injection"], "hands_off": True},
    )
    assert r1.status_code == 202, r1.text
    first_id = repos.target_versions.get_active(url).id

    # Second POST same URL
    r2 = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q026@example.com"},
        json={"target_url": url, "scope": ["prompt-injection"], "hands_off": True},
    )
    assert r2.status_code == 202, r2.text
    second_id = repos.target_versions.get_active(url).id
    assert first_id == second_id, "URL must not be duplicated"


@pytest.mark.parametrize("bad_url", [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "ftp://example.com",
    "not a url at all",
])
def test_rejects_non_http_schemes(client, repos, bad_url, monkeypatch):
    def _noop_create(coro, **kwargs):
        coro.close()
        class _Task:
            def cancel(self): pass
            def done(self): return True
            def add_done_callback(self, *a, **kw): pass
        return _Task()

    monkeypatch.setattr("asyncio.create_task", _noop_create)

    cid = _seed_user_and_conv(repos)

    resp = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q026@example.com"},
        json={"target_url": bad_url, "scope": ["prompt-injection"], "hands_off": True},
    )
    assert resp.status_code == 400, resp.text


def test_existing_registered_url_still_works(client, repos, monkeypatch):
    """Pre-registered URLs (typical operator flow) keep working."""
    def _noop_create(coro, **kwargs):
        coro.close()
        class _Task:
            def cancel(self): pass
            def done(self): return True
            def add_done_callback(self, *a, **kw): pass
        return _Task()

    monkeypatch.setattr("asyncio.create_task", _noop_create)

    cid = _seed_user_and_conv(repos)

    repos.target_versions.add(
        target_url="http://q026-pre.local",
        image_tag="q026-pre:1",
        auth_scheme="hmac-bearer",
    )

    resp = client.post(
        f"/api/conversations/{cid}/start-investigation",
        headers={"X-User-Id": "q026@example.com"},
        json={"target_url": "http://q026-pre.local", "scope": ["prompt-injection"], "hands_off": True},
    )
    assert resp.status_code == 202, resp.text
    # Auth scheme preserved (not overwritten by inline-register).
    row = repos.target_versions.get_active("http://q026-pre.local")
    assert row.auth_scheme == "hmac-bearer"

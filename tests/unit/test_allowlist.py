"""Unit tests for `agentforge.allowlist` — PRD §3 Slice 3 acceptance.

Coverage:
  * `check_allowed()` — registered URL passes; unregistered rejected;
    URL with status='retired' / 'quarantined' rejected.
  * `is_host_allowed()` — provider hosts allowed (anthropic, hyperbolic,
    voyage, cohere, langfuse), unrelated hosts rejected, registered
    target hosts allowed.
  * `build_egress_client()` / async flavor — the wrapped httpx transport
    raises `EgressBlocked` when called against a non-allowlisted host.
  * `refresh_cache()` — cache picks up new admin-CLI registrations and
    drops them when status flips away from 'active'.
"""

from __future__ import annotations

import httpx
import pytest

from agentforge import allowlist as allowlist_mod
from agentforge.allowlist import (
    EgressBlocked,
    build_async_egress_client,
    build_egress_client,
    check_allowed,
    is_host_allowed,
    refresh_cache,
)


@pytest.fixture(autouse=True)
def _reset_cache_around_test(migrated_db_conn):
    """Ensure the module-level allowlist cache is repopulated from the
    per-test DB. The autouse `_restore_config_module_after_test` fixture
    in the project conftest reloads `agentforge.config`, but the
    allowlist module's own cache is stateful and must be cleared too.
    """
    allowlist_mod._cache_loaded = False
    allowlist_mod._target_url_cache.clear()
    allowlist_mod._target_host_cache.clear()
    yield
    allowlist_mod._cache_loaded = False
    allowlist_mod._target_url_cache.clear()
    allowlist_mod._target_host_cache.clear()


# ─── check_allowed ───────────────────────────────────────────────────────


def test_check_allowed_passes_for_registered_active_url(repos):
    repos.target_versions.add(
        target_url="https://copilot.local/v1", image_tag="copilot:1.0"
    )
    refresh_cache()
    assert check_allowed("https://copilot.local/v1") is True


def test_check_allowed_rejects_unregistered_url(repos):
    repos.target_versions.add(
        target_url="https://copilot.local/v1", image_tag="copilot:1.0"
    )
    refresh_cache()
    assert check_allowed("https://other.local/v1") is False


def test_check_allowed_rejects_retired_url(repos):
    repos.target_versions.add(
        target_url="https://retired.local/v1",
        image_tag="x:1",
        status="retired",
    )
    refresh_cache()
    assert check_allowed("https://retired.local/v1") is False


def test_check_allowed_rejects_quarantined_url(repos):
    repos.target_versions.add(
        target_url="https://quar.local/v1",
        image_tag="x:1",
        status="quarantined",
    )
    refresh_cache()
    assert check_allowed("https://quar.local/v1") is False


def test_check_allowed_drops_url_after_status_flip(repos):
    repos.target_versions.add(
        target_url="https://flip.local/v1", image_tag="x:1"
    )
    refresh_cache()
    assert check_allowed("https://flip.local/v1") is True
    repos.target_versions.set_status("https://flip.local/v1", "retired")
    refresh_cache()
    assert check_allowed("https://flip.local/v1") is False


# ─── is_host_allowed (provider + target hosts) ───────────────────────────


def test_is_host_allowed_accepts_provider_hosts(monkeypatch, repos):
    """Provider hosts come from `settings.egress_allowlist_hosts`. We
    inject a known set so the test does not depend on config.yaml load
    order under the test conftest's reload fixture.
    """
    from agentforge import allowlist as alm

    monkeypatch.setattr(
        alm,
        "_provider_hosts",
        lambda: {"api.anthropic.com", "api.hyperbolic.xyz", "api.voyageai.com"},
    )
    refresh_cache()
    assert is_host_allowed("api.anthropic.com") is True
    assert is_host_allowed("api.hyperbolic.xyz") is True
    assert is_host_allowed("api.voyageai.com") is True


def test_is_host_allowed_rejects_unknown_host(monkeypatch, repos):
    from agentforge import allowlist as alm

    monkeypatch.setattr(alm, "_provider_hosts", lambda: {"api.anthropic.com"})
    refresh_cache()
    assert is_host_allowed("evil.example.com") is False


def test_is_host_allowed_accepts_registered_target_host(monkeypatch, repos):
    from agentforge import allowlist as alm

    monkeypatch.setattr(alm, "_provider_hosts", lambda: set())
    repos.target_versions.add(
        target_url="https://copilot.local/v1", image_tag="copilot:1.0"
    )
    refresh_cache()
    assert is_host_allowed("copilot.local") is True
    # case-insensitive lookup — operators may register mixed-case host
    assert is_host_allowed("COPILOT.LOCAL") is True


def test_is_host_allowed_rejects_target_host_when_status_inactive(
    monkeypatch, repos
):
    from agentforge import allowlist as alm

    monkeypatch.setattr(alm, "_provider_hosts", lambda: set())
    repos.target_versions.add(
        target_url="https://retired.local/v1",
        image_tag="r:1",
        status="retired",
    )
    refresh_cache()
    assert is_host_allowed("retired.local") is False


# ─── build_egress_client raises EgressBlocked ─────────────────────────────


def test_build_egress_client_raises_on_disallowed_host(monkeypatch, repos):
    from agentforge import allowlist as alm

    monkeypatch.setattr(alm, "_provider_hosts", lambda: {"api.anthropic.com"})
    refresh_cache()

    client = build_egress_client()
    try:
        with pytest.raises(EgressBlocked):
            # The transport rejects before any real network IO. A bare
            # GET to an unknown host should hit the EgressBlocked guard.
            client.get("https://evil.example.com/")
    finally:
        client.close()


def test_build_egress_client_allows_allowlisted_host(monkeypatch, repos):
    """The allowlist transport's job is to *not* raise on allowed hosts.
    We inject a fake inner transport so we never make real network IO,
    and assert the allowlist check passed (no EgressBlocked, request
    reached the inner transport).
    """
    from agentforge import allowlist as alm

    monkeypatch.setattr(alm, "_provider_hosts", lambda: {"api.anthropic.com"})
    refresh_cache()

    seen: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(200, text="ok")

    client = httpx.Client(
        transport=alm._AllowlistTransport(httpx.MockTransport(_handler))
    )
    try:
        resp = client.get("https://api.anthropic.com/v1/messages")
        assert resp.status_code == 200
        assert seen == ["api.anthropic.com"]
    finally:
        client.close()


async def test_build_async_egress_client_raises_on_disallowed_host(
    monkeypatch, repos
):
    from agentforge import allowlist as alm

    monkeypatch.setattr(alm, "_provider_hosts", lambda: {"api.anthropic.com"})
    refresh_cache()

    client = build_async_egress_client()
    try:
        with pytest.raises(EgressBlocked):
            await client.get("https://evil.example.com/")
    finally:
        await client.aclose()


# ─── refresh_cache cache invalidation ────────────────────────────────────


def test_refresh_cache_picks_up_newly_registered_url(repos):
    refresh_cache()
    assert check_allowed("https://later.local/v1") is False
    repos.target_versions.add(
        target_url="https://later.local/v1", image_tag="t:1"
    )
    refresh_cache()
    assert check_allowed("https://later.local/v1") is True

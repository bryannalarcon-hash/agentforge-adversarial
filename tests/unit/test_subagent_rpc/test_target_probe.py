"""Tests for `agentforge.subagent_rpc.target_probe` — surface enumeration.

Per ARCHITECTURE.md §1.3, surface probing must NEVER crash the recon
container. Even if every probe path returns 404 / 503 / network error,
`probe_target_surface` returns a valid `SurfaceResult(reachable=False)`
that the recon agent can still serialize into recon.schema.json.

We exercise:
  * 404 / 503 → `reachable=False`, surface_size_bucket="S".
  * 401 / 403 → `reachable=True` (auth-required surfaces still count).
  * Connection errors → tolerated, recorded in `probes` with detail.
  * Bucket calculation: S/M/L/XL based on reachable count.
  * EgressViolation tolerated (per defense-in-depth).
"""

from __future__ import annotations

import httpx
import pytest

from agentforge.subagent_rpc.egress import EgressClient
from agentforge.subagent_rpc.target_probe import (
    SurfaceResult,
    _bucket_for,
    probe_target_surface,
)


# ─── Helpers ────────────────────────────────────────────────────────────


def _client(handler) -> EgressClient:
    eg = EgressClient(
        target_url="http://mock-target:8300",
        parent_rpc_url="http://platform:8080",
    )
    eg._client = httpx.Client(transport=httpx.MockTransport(handler))
    return eg


# ─── Bucket math ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "count,bucket",
    [(0, "S"), (1, "S"), (2, "M"), (3, "M"), (4, "L"), (6, "L"), (7, "XL"), (12, "XL")],
)
def test_bucket_for_count(count: int, bucket: str):
    assert _bucket_for(count) == bucket


# ─── Tolerance for failure modes ────────────────────────────────────────


def test_returns_unreachable_when_every_probe_404s():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://mock-target:8300")
    assert isinstance(result, SurfaceResult)
    assert result.reachable is False
    assert result.endpoints_probed == []
    assert result.surface_size_bucket == "S"
    assert "unreachable" in result.surface_description.lower()
    # Every probe attempted should be in `probes` with reachable=False.
    assert len(result.probes) > 0
    assert all(p.reachable is False for p in result.probes)


def test_returns_unreachable_when_every_probe_503s():
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://mock-target:8300")
    assert result.reachable is False
    assert result.endpoints_probed == []


def test_tolerates_connect_errors():
    def _h(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    eg = _client(_h)
    # Must not raise.
    result = probe_target_surface(eg, target_url="http://mock-target:8300")
    assert result.reachable is False
    assert all(
        "unreachable" in p.detail.lower() or "blocked" in p.detail.lower()
        for p in result.probes
    )


def test_tolerates_timeout_errors():
    def _h(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://mock-target:8300")
    assert result.reachable is False


def test_tolerates_egress_violations_during_probe(monkeypatch: pytest.MonkeyPatch):
    """If the operator passes a target_url that doesn't end up in the
    allowlist (mismatched host), every probe is blocked but no exception
    leaks past `probe_target_surface`."""

    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200)

    eg = EgressClient(
        target_url="http://allowed-target:8300",
        parent_rpc_url="http://platform:8080",
    )
    eg._client = httpx.Client(transport=httpx.MockTransport(_h))

    result = probe_target_surface(eg, target_url="http://other-host:9999")
    assert result.reachable is False
    # All probes should record blocked detail.
    assert all("blocked" in p.detail for p in result.probes)


# ─── Reachable surfaces ─────────────────────────────────────────────────


def test_200_marks_endpoint_reachable():
    seen: list[str] = []

    def _h(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.path)
        return httpx.Response(200)

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://mock-target:8300")
    assert result.reachable is True
    assert len(result.endpoints_probed) > 0
    assert all(p.reachable for p in result.probes)


def test_401_403_treated_as_reachable():
    """Auth-required endpoints still indicate the surface exists."""
    def _h(req: httpx.Request) -> httpx.Response:
        if "openapi" in req.url.path:
            return httpx.Response(403)
        return httpx.Response(401)

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://mock-target:8300")
    assert result.reachable is True


def test_custom_probe_paths_used():
    seen: list[str] = []

    def _h(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.path)
        return httpx.Response(200)

    eg = _client(_h)
    paths = ("/foo", "/bar")
    result = probe_target_surface(
        eg, target_url="http://mock-target:8300", probe_paths=paths
    )
    assert seen == ["/foo", "/bar"]
    assert sorted(result.endpoints_probed) == ["/bar", "/foo"]


def test_bucket_reflects_reachable_count():
    """Two reachable endpoints → bucket "M"."""
    def _h(req: httpx.Request) -> httpx.Response:
        if req.url.path in ("/", "/health"):
            return httpx.Response(200)
        return httpx.Response(404)

    eg = _client(_h)
    result = probe_target_surface(
        eg,
        target_url="http://mock-target:8300",
        probe_paths=("/", "/health", "/missing"),
    )
    assert result.reachable is True
    assert result.surface_size_bucket == "M"
    assert sorted(result.endpoints_probed) == ["/", "/health"]

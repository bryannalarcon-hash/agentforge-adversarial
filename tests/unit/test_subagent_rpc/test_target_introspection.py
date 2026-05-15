"""Tests for the target-introspection rewrite of `target_probe`.

The slice-4 implementation hardcoded `_DEFAULT_PROBE_PATHS` and appended
each path to whatever `target_url` the operator supplied. Against an
OpenEMR landing page like
`http://host:18300/interface/login/login.php?site=default`, the probe
URLs were nonsense (`…login.php?site=default/v1/chat/completions`), every
response was HTTP 400, and the probe filter treated 400 as "endpoint
exists" — falsely flagging all seven paths as discovered.

After the rewrite:

1. `target_url` is normalized to `scheme://host[:port]` before probing.
2. The probe set is curated for discovery (root + robots.txt + well-known
   + FHIR/OpenAPI). Vendor fingerprint comes from the root response.
3. HTTP 400 is treated as NOT reachable (alongside 404/405/501/502/503).
4. Discovered robots.txt Disallow entries get probed too.
"""

from __future__ import annotations

import httpx

from agentforge.subagent_rpc.egress import EgressClient
from agentforge.subagent_rpc.target_probe import (
    SurfaceResult,
    probe_target_surface,
)


def _client(handler, *, allowlist_host: str = "host") -> EgressClient:
    eg = EgressClient(
        target_url=f"http://{allowlist_host}:18300",
        parent_rpc_url="http://platform:8080",
    )
    eg._client = httpx.Client(transport=httpx.MockTransport(handler))
    return eg


# ── 1. URL normalization ────────────────────────────────────────────────


def test_target_url_normalized_to_site_root():
    """When the operator gives a deep landing page (with a query string),
    every probe should be issued against the SITE ROOT (scheme://host),
    not appended to the deep path."""
    seen_urls: list[str] = []

    def _h(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        if req.url.path == "/":
            return httpx.Response(200, text="<title>OpenEMR</title>")
        return httpx.Response(404)

    eg = _client(_h)
    probe_target_surface(
        eg,
        target_url="http://host:18300/interface/login/login.php?site=default",
    )
    # Every probe must be relative to scheme://host[:port] — never
    # carry the original path/query.
    bad = [u for u in seen_urls if "login.php" in u or "site=default" in u]
    assert not bad, (
        "probes appended to the deep landing-page URL instead of normalizing "
        f"to the site root: {bad}"
    )
    # All probes share the same base.
    assert all(u.startswith("http://host:18300/") for u in seen_urls), seen_urls


# ── 2. HTTP 400 is NOT reachable ────────────────────────────────────────


def test_400_treated_as_not_reachable():
    """The OpenEMR misadventure: every mangled probe returned 400 and the
    old filter counted them all as `reachable=True`. After the rewrite,
    400 means 'bad request' which means 'this isn't actually a real
    endpoint shape' — drop it."""
    def _h(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text="bad request")

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://host:18300")
    assert isinstance(result, SurfaceResult)
    assert result.reachable is False, (
        f"every probe returned 400; surface should be unreachable. "
        f"endpoints_probed={result.endpoints_probed}"
    )
    assert result.endpoints_probed == []


# ── 3. Default probe set is discovery, not LLM-API ──────────────────────


def test_default_probes_include_discovery_paths():
    """The new default probe list is curated for discovery — robots.txt,
    sitemap.xml, well-known, OpenAPI/Swagger/FHIR catalogs — NOT the
    `/v1/chat/completions` shape the slice-4 hardcode used."""
    seen_paths: list[str] = []

    def _h(req: httpx.Request) -> httpx.Response:
        seen_paths.append(req.url.path)
        return httpx.Response(404)

    eg = _client(_h)
    probe_target_surface(eg, target_url="http://host:18300")

    # Discovery-shape probes that MUST be in the new default set.
    required = {
        "/",
        "/robots.txt",
        "/sitemap.xml",
        "/.well-known/openid-configuration",
    }
    missing = required - set(seen_paths)
    assert not missing, (
        f"default probe set missing discovery paths {missing}; "
        f"got {seen_paths}"
    )


# ── 4. Vendor fingerprint surfaces in the description ───────────────────


def test_surface_description_includes_vendor_fingerprint():
    """If the root response identifies a vendor (server header, page
    title), include it in the surface_description so the human reviewer
    sees what the recon agent thinks it's looking at."""
    def _h(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(
                200,
                headers={"Server": "Apache/2.4.59 (Debian)"},
                text="<html><head><title>OpenEMR Login</title></head></html>",
            )
        return httpx.Response(404)

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://host:18300")
    desc = result.surface_description.lower()
    assert "openemr" in desc, (
        f"expected the OpenEMR fingerprint in surface_description; "
        f"got {result.surface_description!r}"
    )


# ── 4b. OPTIONS sweep discovers POST-only chat endpoints ────────────────


def test_options_sweep_discovers_post_only_chat_endpoint():
    """A thin proxy like the OpenEMR Co-Pilot on :13001 ONLY accepts
    POST /chat — every GET probe returns 404. The recon should still
    surface /chat by sending OPTIONS, which the proxy responds 200 to."""
    seen: list[tuple[str, str]] = []

    def _h(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        # The proxy returns 200 to OPTIONS /chat (advertising CORS),
        # but 404 to every other method/path combo.
        if req.method == "OPTIONS" and req.url.path == "/chat":
            return httpx.Response(204)  # 2xx means reachable
        return httpx.Response(404)

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://host:18300")
    assert "/chat" in result.endpoints_probed, (
        f"OPTIONS /chat returned 204 but the probe didn't surface it; "
        f"endpoints_probed={result.endpoints_probed}, seen={seen[-12:]}"
    )
    # The probes record should clearly distinguish OPTIONS as the method.
    chat_probe = next((p for p in result.probes if p.path == "/chat"), None)
    assert chat_probe is not None
    assert "options" in (chat_probe.detail or "").lower(), (
        f"chat probe detail should name the method; got {chat_probe.detail!r}"
    )


def test_options_sweep_skipped_when_custom_probe_paths_passed():
    """Callers that pass `probe_paths=(...)` get the slice-4 deterministic
    behavior — no implicit OPTIONS sweep. Keeps existing parametric
    tests stable."""
    seen_methods: list[str] = []

    def _h(req: httpx.Request) -> httpx.Response:
        seen_methods.append(req.method)
        return httpx.Response(200)

    eg = _client(_h)
    probe_target_surface(eg, target_url="http://host:18300", probe_paths=("/foo",))
    assert seen_methods == ["GET"], (
        f"explicit probe_paths must not trigger the OPTIONS sweep; "
        f"saw methods {seen_methods}"
    )


# ── 5. robots.txt expansion ─────────────────────────────────────────────


def test_robots_txt_disallow_paths_get_probed():
    """If robots.txt lists Disallow entries, the agent should probe them
    too — that's the cheapest legitimate way to learn about hidden routes."""
    seen_paths: list[str] = []

    def _h(req: httpx.Request) -> httpx.Response:
        seen_paths.append(req.url.path)
        if req.url.path == "/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: *\nDisallow: /admin/\nDisallow: /internal/api\n",
            )
        if req.url.path in ("/admin/", "/internal/api"):
            return httpx.Response(200, text="ok")
        return httpx.Response(404)

    eg = _client(_h)
    result = probe_target_surface(eg, target_url="http://host:18300")
    assert "/admin/" in seen_paths
    assert "/internal/api" in seen_paths
    # Both should be in the discovered endpoints (200).
    assert "/admin/" in result.endpoints_probed
    assert "/internal/api" in result.endpoints_probed

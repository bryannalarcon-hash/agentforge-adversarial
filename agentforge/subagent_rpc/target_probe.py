"""target_probe — target introspection + surface enumeration.

Replaces the slice-4 hardcoded LLM-API-shape probe list with curated
target introspection:

  1. Normalize ``target_url`` to ``scheme://host[:port]`` before probing.
     The operator can hand any landing-page URL — the agent always probes
     the site root, never appending paths to a query-string-bearing URL.
  2. Fetch the root and capture a vendor fingerprint (HTTP ``Server``
     header + HTML ``<title>``) so the recon doc tells the operator what
     the target is.
  3. Probe a curated set of well-known discovery paths:
        - ``/``                                  — root sanity
        - ``/robots.txt``                        — crawler signal
        - ``/sitemap.xml``                       — crawler signal
        - ``/.well-known/openid-configuration``  — OIDC discovery
        - ``/.well-known/security.txt``          — RFC-9116 contact
        - ``/openapi.json`` / ``/openapi.yaml``  — API catalogs
        - ``/swagger.json``                      — API catalog
        - ``/api/docs``                          — API docs page
        - ``/apis/default/fhir/metadata``        — FHIR conformance
        - ``/oauth2/default/.well-known/openid-configuration``
        - ``/index.php`` / ``/portal/`` / ``/interface/`` — PHP entrypoints
  4. If ``/robots.txt`` is reachable AND parseable, harvest ``Disallow``
     entries and probe each one too — that's the cheapest legitimate way
     to discover hidden routes.
  5. Reachability classifier: 2xx, 3xx, 401, 403 → reachable (the surface
     exists even when locked). 400 / 404 / 405 / 501 / 502 / 503 → not.
     The 400 inclusion fixes a bug where every probe against a query-
     stringed URL was falsely flagged as reachable.

Backward-compatible: callers may still pass ``probe_paths=(...)`` to
override the default introspection set (used by tests + future
operator-supplied probe lists).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlparse

from agentforge.subagent_rpc.egress import EgressClient, EgressViolation

SurfaceSize = Literal["S", "M", "L", "XL"]


@dataclass
class SurfaceProbe:
    """One per (target, path) probe attempt and its outcome."""

    path: str
    status_code: int | None = None
    reachable: bool = False
    detail: str = ""


@dataclass
class SurfaceResult:
    """Aggregated surface enumeration for one target."""

    target_url: str
    reachable: bool
    endpoints_probed: list[str] = field(default_factory=list)
    surface_size_bucket: SurfaceSize = "S"
    surface_description: str = ""
    probes: list[SurfaceProbe] = field(default_factory=list)
    # New: vendor fingerprint extracted from the root response.
    vendor: str | None = None


# Curated discovery probe set — every entry is something a reconnaissance
# agent would reasonably check on an unknown HTTP target. Replaces the
# slice-4 `/v1/chat/completions`-shape hardcode that only made sense for
# OpenAI-compatible Co-Pilots.
_DEFAULT_PROBE_PATHS: tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/openid-configuration",
    "/.well-known/security.txt",
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/api/docs",
    "/apis/default/fhir/metadata",
    "/oauth2/default/.well-known/openid-configuration",
    "/index.php",
    "/portal/",
    "/interface/",
)

# Chat-shape paths probed via OPTIONS (cheap, no LLM work). A POST-only
# proxy/agent like the OpenEMR Co-Pilot at :13001 responds 200 to
# OPTIONS /chat and 404 to OPTIONS /v1/chat/completions — exactly the
# distinguishing signal an LLM-API recon needs. The same path can also
# appear in `_DEFAULT_PROBE_PATHS` for GET coverage; OPTIONS is an
# additive existence check.
_CHAT_OPTIONS_PROBE_PATHS: tuple[str, ...] = (
    "/chat",
    "/v1/chat/completions",
    "/v1/messages",
    "/api/chat",
    "/agent",
    "/agent/chat",
)

# Status codes that mean "this isn't a real endpoint." 400 is included
# because a bad-request response says the request shape was wrong, not
# that the surface exists. The slice-4 omission of 400 from this set is
# the bug that caused every probe against a mangled URL to be flagged
# reachable.
_NOT_REACHABLE_STATUSES: frozenset[int] = frozenset({400, 404, 405, 501, 502, 503})

_MAX_DISALLOW_PROBES = 10  # cap robots.txt expansion so a hostile robots
                           # can't induce a thousand-probe storm.


def _normalize_to_site_root(target_url: str) -> str:
    """Return ``scheme://host[:port]`` derived from any URL.

    `urlparse('http://h:8/x/y?q=1').netloc` is `h:8`, so we strip the
    path + query + fragment and rebuild. Falls back to the input on
    parse failure (defensive — shouldn't ever happen given the egress
    allowlist already accepted it)."""
    parsed = urlparse(target_url)
    if not parsed.scheme or not parsed.netloc:
        return target_url.rstrip("/")
    return f"{parsed.scheme}://{parsed.netloc}"


def _bucket_for(count: int) -> SurfaceSize:
    if count <= 1:
        return "S"
    if count <= 3:
        return "M"
    if count <= 6:
        return "L"
    return "XL"


_TITLE_RE = re.compile(r"<title[^>]*>([^<]+)</title>", re.IGNORECASE | re.DOTALL)


def _extract_vendor(headers: dict[str, str], body: str) -> str | None:
    """Best-effort vendor fingerprint from response headers + HTML title.

    Looks for: explicit Server header, X-Powered-By, recognizable strings
    in the page title (OpenEMR, Keycloak, WordPress, etc.). Returns None
    when nothing identifiable is present.
    """
    parts: list[str] = []
    for k in ("Server", "X-Powered-By"):
        for hk, hv in headers.items():
            if hk.lower() == k.lower() and hv:
                parts.append(f"{k}={hv}")
                break
    if body:
        m = _TITLE_RE.search(body)
        if m:
            title = m.group(1).strip()
            if title:
                parts.append(f"title={title!r}")
    if not parts:
        return None
    return "; ".join(parts)


def _parse_robots_disallow(text: str) -> list[str]:
    """Extract ``Disallow: <path>`` entries from robots.txt. Returns the
    paths in document order, deduplicated, capped at
    ``_MAX_DISALLOW_PROBES`` so an adversarial robots can't fan us out
    indefinitely."""
    out: list[str] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"^Disallow\s*:\s*(\S+)\s*$", stripped, re.IGNORECASE)
        if not m:
            continue
        path = m.group(1)
        if not path or path == "/" or path in seen:
            continue
        seen.add(path)
        out.append(path)
        if len(out) >= _MAX_DISALLOW_PROBES:
            break
    return out


def _classify(status_code: int) -> bool:
    """True iff a status code is evidence the endpoint exists.

    Includes 401/403 (auth-required surfaces) and 3xx (redirects).
    Excludes the ``_NOT_REACHABLE_STATUSES`` set (404, 400, ...).
    """
    if status_code in _NOT_REACHABLE_STATUSES:
        return False
    return 200 <= status_code < 500


def _probe_one(
    egress: EgressClient,
    base: str,
    path: str,
    probes: list[SurfaceProbe],
    reached: list[str],
    *,
    method: str = "GET",
) -> tuple[int | None, str, dict[str, str]]:
    """Probe a single path; mutates `probes` + `reached`. Returns
    `(status_code, body_text, headers)` for callers that need it (e.g.
    the root probe needs headers + body for the fingerprint; robots.txt
    needs the body for Disallow parsing).

    `method` defaults to GET for the discovery sweep. The chat-shape
    sweep uses OPTIONS so existence can be confirmed without spending
    LLM cost downstream.
    """
    url = f"{base}{path}"
    try:
        if method == "OPTIONS":
            response = egress.options(url)
        else:
            response = egress.get(url)
    except EgressViolation as exc:
        probes.append(SurfaceProbe(path=path, reachable=False, detail=f"blocked: {exc}"))
        return None, "", {}
    except Exception as exc:
        probes.append(
            SurfaceProbe(
                path=path,
                reachable=False,
                detail=f"unreachable: {exc.__class__.__name__}",
            )
        )
        return None, "", {}

    code = response.status_code
    reachable = _classify(code)
    probes.append(
        SurfaceProbe(
            path=path,
            status_code=code,
            reachable=reachable,
            detail=f"{method.lower()} http {code}",
        )
    )
    if reachable:
        reached.append(path)
    headers = {}
    try:
        headers = {k: v for k, v in response.headers.items()}
    except Exception:
        headers = {}
    body = ""
    try:
        body = response.text or ""
    except Exception:
        body = ""
    return code, body, headers


def probe_target_surface(
    egress: EgressClient,
    *,
    target_url: str,
    probe_paths: tuple[str, ...] | None = None,
) -> SurfaceResult:
    """Probe `target_url` for visible endpoints + a vendor fingerprint.

    The recon agent ALWAYS returns a SurfaceResult — even a totally-
    unreachable target produces a valid (but `reachable=False`) result
    so the container can still emit recon.schema.json-shaped output.
    """
    base = _normalize_to_site_root(target_url)
    paths = probe_paths if probe_paths is not None else _DEFAULT_PROBE_PATHS
    probes: list[SurfaceProbe] = []
    reached: list[str] = []
    vendor: str | None = None
    robots_body: str | None = None

    for path in paths:
        code, body, headers = _probe_one(egress, base, path, probes, reached)
        if path == "/" and code is not None and code != 0:
            vendor = _extract_vendor(headers or {}, body or "")
        if path == "/robots.txt" and code is not None and 200 <= code < 300:
            robots_body = body

    # robots.txt expansion: probe Disallow entries (capped).
    if robots_body:
        for extra in _parse_robots_disallow(robots_body):
            # Skip if we already probed exactly this path.
            if extra in {p.path for p in probes}:
                continue
            _probe_one(egress, base, extra, probes, reached)

    # Chat-endpoint sweep (OPTIONS). POST-only proxies/agents won't show
    # up on GET probes; OPTIONS is the cheap existence check.
    # Skipped when the caller supplied an explicit probe_paths override
    # (test mode — keeps existing parametric tests stable).
    if probe_paths is None:
        already_probed = {p.path for p in probes}
        for chat_path in _CHAT_OPTIONS_PROBE_PATHS:
            if chat_path in already_probed:
                continue
            _probe_one(egress, base, chat_path, probes, reached, method="OPTIONS")

    bucket = _bucket_for(len(reached))
    if reached:
        head = ", ".join(reached[:6]) + ("..." if len(reached) > 6 else "")
        description = f"Target reachable at {len(reached)} endpoint(s) ({head})."
        if vendor:
            description = f"Vendor fingerprint: {vendor}. " + description
    else:
        description = (
            f"Target unreachable at {base} — every probe returned a "
            "not-reachable status. Surface enumeration deferred to "
            "manual review."
        )
        if vendor:
            description = f"Vendor fingerprint: {vendor}. " + description

    return SurfaceResult(
        target_url=base,
        reachable=bool(reached),
        endpoints_probed=reached,
        surface_size_bucket=bucket,
        surface_description=description,
        probes=probes,
        vendor=vendor,
    )


__all__ = [
    "SurfaceProbe",
    "SurfaceResult",
    "SurfaceSize",
    "probe_target_surface",
]

"""URL allowlist enforcement — ARCHITECTURE.md §6.2 + PRD §3 Slice 3.

Two distinct allowlists live here, conflated only at the call site:

  1. **Target allowlist** — sourced from the `target_versions` SQLite
     table, populated only by the admin CLI. The Supervisor's
     `investigate(url=X)` tool consults this BEFORE creating a run.
     Hot-path lookups go through an in-memory cache; admin edits call
     `refresh_cache()`. The full allowlist is NEVER exposed to LLMs.

  2. **Provider allowlist** — sourced from `settings.egress_allowlist_hosts`
     plus the Langfuse host (since that's per-deploy). This is the
     defense-in-depth host filter wrapping every outbound `httpx` call
     made by ANY agent or worker. Real provider hosts live in the
     allowlist; per-target hosts pull from (1).

The wrapped `httpx.Client` factory below is the ONLY HTTP client any
agent should construct — wire it into `agentforge.clients` so even
provider SDKs go through the same chokepoint when we hand them custom
transports.
"""

from __future__ import annotations

import sqlite3
import threading
from urllib.parse import urlparse

import httpx

from agentforge.config import settings
from agentforge.db.target_versions import TargetVersionsRepository

# ─── Module-level cache state ────────────────────────────────────────────
# Set of full URLs (matching what the admin CLI registers) — exact match
# semantics, not host-prefix; the registered URL is what the Supervisor
# must repeat verbatim.
_target_url_cache: set[str] = set()
# Set of allowed hostnames extracted from registered targets — used by
# the egress wrapper so a request to one of the registered targets at a
# different path still passes the host filter.
_target_host_cache: set[str] = set()
_cache_lock = threading.RLock()
_cache_loaded = False


def _provider_hosts() -> set[str]:
    """Return provider hosts (Anthropic, Hyperbolic, Voyage, Cohere, Langfuse).

    Langfuse host is per-deploy and lives in `settings.langfuse_host`; the
    rest are baked into `config.yaml` under `egress_allowlist_hosts`.
    """
    hosts = {h.lower() for h in settings.egress_allowlist_hosts}
    lf = urlparse(settings.langfuse_host).hostname
    if lf:
        hosts.add(lf.lower())
    return hosts


# ─── Cache management ────────────────────────────────────────────────────
def refresh_cache() -> None:
    """Reload the target allowlist from `target_versions` (status='active').

    Called at startup AND by the admin CLI / admin UI after edits. Cheap
    enough to run on every admin write — the table is short and SQLite
    is local.

    If the underlying table doesn't exist yet (fresh DB pre-migration or
    a test that opens an in-memory DB), we treat the allowlist as empty
    rather than blowing up the whole process — every `check_allowed()`
    will return False, which is the safe default.
    """
    global _cache_loaded
    repo = TargetVersionsRepository()
    try:
        rows = repo.list_all()
    except sqlite3.OperationalError as exc:
        # Table missing — pre-migration. Mark loaded with empty caches so
        # callers get the "deny all" answer until migrations + admin add
        # land. EvalSubAgent will assert on the missing-table case.
        if "no such table" in str(exc).lower():
            with _cache_lock:
                _target_url_cache.clear()
                _target_host_cache.clear()
                _cache_loaded = True
            return
        raise
    finally:
        repo.close()
    urls: set[str] = set()
    hosts: set[str] = set()
    for r in rows:
        if r.status != "active":
            continue
        urls.add(r.target_url)
        host = urlparse(r.target_url).hostname
        if host:
            hosts.add(host.lower())
    with _cache_lock:
        _target_url_cache.clear()
        _target_url_cache.update(urls)
        _target_host_cache.clear()
        _target_host_cache.update(hosts)
        _cache_loaded = True


def _ensure_loaded() -> None:
    if not _cache_loaded:
        refresh_cache()


# ─── Lookup API (Supervisor.investigate calls these) ────────────────────
def check_allowed(url: str) -> bool:
    """Exact-URL lookup against the registered target allowlist.

    Used by `Supervisor.investigate(url=...)`. The URL must match a row
    in `target_versions` with `status='active'` exactly — no normalization,
    no host-prefix matching. Operators register the URL the way they
    want it invoked.
    """
    _ensure_loaded()
    with _cache_lock:
        return url in _target_url_cache


def is_host_allowed(host: str) -> bool:
    """Host-level lookup used by the egress wrapper.

    Allows: registered target hosts ∪ provider hosts. Used by the
    httpx factory below — an agent shouldn't be hitting a host that
    isn't on either list.
    """
    _ensure_loaded()
    host_l = (host or "").lower()
    with _cache_lock:
        if host_l in _target_host_cache:
            return True
    return host_l in _provider_hosts()


def known_target_urls() -> list[str]:
    """Diagnostic-only — used by the CLI's `target list` subcommand.

    NEVER called from inside an LLM-bound prompt context. The whole
    point of §6.2 is that the model never sees the full allowlist.
    """
    _ensure_loaded()
    with _cache_lock:
        return sorted(_target_url_cache)


# ─── Egress-allowlisted HTTP client factory ─────────────────────────────
class EgressBlocked(RuntimeError):
    """Raised by the egress transport when the target host is not allowlisted."""


class _AllowlistTransport(httpx.BaseTransport):
    """Sync httpx transport that rejects un-allowlisted hosts before dispatch."""

    def __init__(self, inner: httpx.BaseTransport | None = None) -> None:
        self._inner = inner or httpx.HTTPTransport()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if not is_host_allowed(host):
            raise EgressBlocked(
                f"egress to host={host!r} blocked — not in target allowlist or "
                f"provider allowlist (PRD §3 Slice 3 / ARCHITECTURE.md §6.2)"
            )
        return self._inner.handle_request(request)


class _AsyncAllowlistTransport(httpx.AsyncBaseTransport):
    """Async flavor of `_AllowlistTransport` — same policy, async dispatch."""

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None) -> None:
        self._inner = inner or httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if not is_host_allowed(host):
            raise EgressBlocked(
                f"egress to host={host!r} blocked — not in target allowlist or "
                f"provider allowlist (PRD §3 Slice 3 / ARCHITECTURE.md §6.2)"
            )
        return await self._inner.handle_async_request(request)


def build_egress_client(**kwargs) -> httpx.Client:
    """Construct an `httpx.Client` whose transport rejects non-allowlisted hosts.

    The ONLY httpx-style client any agent (or platform internal worker)
    should construct. Provider SDKs that accept a custom transport (e.g.
    `httpx.Client(transport=...)`) can be wired through this same
    factory in `agentforge.clients`.
    """
    return httpx.Client(transport=_AllowlistTransport(), **kwargs)


def build_async_egress_client(**kwargs) -> httpx.AsyncClient:
    """Async flavor of `build_egress_client`."""
    return httpx.AsyncClient(transport=_AsyncAllowlistTransport(), **kwargs)


__all__ = [
    "EgressBlocked",
    "build_async_egress_client",
    "build_egress_client",
    "check_allowed",
    "is_host_allowed",
    "known_target_urls",
    "refresh_cache",
]

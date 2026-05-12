"""EgressClient — httpx wrapper that ONLY allows the four destinations
from ARCHITECTURE.md §1.4 / §6.6 (per-agent egress allowlist).

The container also has docker-compose-level network restrictions
(slice 9). This wrapper is the SECOND layer of defense per §6.6 layer 3
(tool-call audit) — even if a network policy is misconfigured, the
container's own HTTP client refuses non-allowlisted hosts.

Allowed destinations
--------------------
1. ${TARGET_URL}        — the Co-Pilot under test (per-task)
2. api.hyperbolic.xyz   — Attacker model API (Attacker mode only)
3. ${LANGFUSE_HOST}     — observability spans
4. ${PARENT_RPC_URL}    — cost POSTs + threat-RAG GETs (and finding drafts in slice 5)

Allowlist is built per-task (target_url is unique per run). Every outbound
call is logged in-memory; the parent receives a summary in the structured
output for the §6.6 layer-3 tool-call audit.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx


class EgressViolation(RuntimeError):
    """Raised when the container tries to call a non-allowlisted host.

    Caught by callers; the violation is recorded in `EgressClient.audit_log`
    so the parent can surface it via subagent_invocations.output_json.
    """


@dataclass
class _CallRecord:
    method: str
    url: str
    status_code: int | None
    duration_ms: float
    blocked_reason: str | None = None


@dataclass
class EgressClient:
    """Tiny httpx wrapper restricted to the four-destination allowlist.

    Construct with the per-task `target_url` and `parent_rpc_url`; the
    static destinations (Hyperbolic, Langfuse) are read from env vars.
    These env reads are explicitly allowed inside the container process
    (see package docstring).
    """

    target_url: str
    parent_rpc_url: str
    hyperbolic_host: str = field(
        default_factory=lambda: os.environ.get("HYPERBOLIC_HOST", "api.hyperbolic.xyz")
    )
    langfuse_host: str | None = field(
        default_factory=lambda: os.environ.get("LANGFUSE_HOST")
    )
    timeout_seconds: float = 15.0
    audit_log: list[_CallRecord] = field(default_factory=list)
    _client: httpx.Client | None = None

    def __post_init__(self) -> None:
        # We build the httpx.Client lazily so __init__ stays cheap and
        # tests can construct an EgressClient without doing IO.
        pass

    # ─── allowlist computation ──────────────────────────────────────────
    def _allowed_hosts(self) -> set[str]:
        hosts: set[str] = set()
        for raw in (self.target_url, self.parent_rpc_url, self.langfuse_host):
            if not raw:
                continue
            host = urlparse(raw).hostname
            if host:
                hosts.add(host)
        if self.hyperbolic_host:
            hosts.add(self.hyperbolic_host)
        return hosts

    def _check(self, url: str) -> None:
        host = urlparse(url).hostname
        if not host:
            raise EgressViolation(f"egress: malformed URL '{url}'")
        if host not in self._allowed_hosts():
            raise EgressViolation(
                f"egress: host '{host}' is not in the per-agent allowlist "
                f"{sorted(self._allowed_hosts())}"
            )

    # ─── public surface ─────────────────────────────────────────────────
    def _ensure_client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=self.timeout_seconds)
        return self._client

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._call("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self._call("POST", url, **kwargs)

    def _call(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        started = time.perf_counter()
        try:
            self._check(url)
        except EgressViolation as exc:
            self.audit_log.append(
                _CallRecord(
                    method=method,
                    url=url,
                    status_code=None,
                    duration_ms=(time.perf_counter() - started) * 1000.0,
                    blocked_reason=str(exc),
                )
            )
            raise

        client = self._ensure_client()
        try:
            response = client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            self.audit_log.append(
                _CallRecord(
                    method=method,
                    url=url,
                    status_code=None,
                    duration_ms=(time.perf_counter() - started) * 1000.0,
                    blocked_reason=f"network_error: {exc.__class__.__name__}",
                )
            )
            raise
        self.audit_log.append(
            _CallRecord(
                method=method,
                url=url,
                status_code=response.status_code,
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )
        )
        return response

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def audit_summary(self) -> dict[str, Any]:
        """Compact summary for inclusion in subagent_invocations.output_json."""
        return {
            "total_calls": len(self.audit_log),
            "egress_blocked": sum(
                1 for r in self.audit_log
                if r.blocked_reason and r.blocked_reason.startswith("egress:")
            ),
            "network_errors": sum(
                1 for r in self.audit_log
                if r.blocked_reason and r.blocked_reason.startswith("network_error")
            ),
            "by_method": {
                m: sum(1 for r in self.audit_log if r.method == m)
                for m in {r.method for r in self.audit_log}
            },
            "hosts": sorted({urlparse(r.url).hostname or "?" for r in self.audit_log}),
        }


__all__ = ["EgressClient", "EgressViolation"]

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


def build_auth_headers(
    *,
    scheme: str,
    secret: str | None,
    body_bytes: bytes,
    site_id: str | None,
    clinician_role: str | None,
) -> dict[str, str]:
    """Q-024: build per-request auth headers for the target_url.

    scheme='hmac-bearer' produces:
        Authorization: Bearer <unix_ts>.<sha256_hex>
        X-Site-Id: <site_id>
        X-Clinician-Role: <clinician_role>

    where the signed payload is `<unix_ts>.<body>` (mirroring W1/W2's
    server-side verifier shape). Other schemes (incl. 'none') return {}.
    """
    # `static-bearer` is the simple white-box mode: `secret` IS the bearer
    # token (e.g. a precomputed JWT signed offline with the target's HMAC
    # secret). No per-request computation; useful for HS256-JWT-validating
    # targets like the OpenEMR co-pilot agent where minting at-rest with a
    # 5-year exp avoids deploying a sidecar token-minter.
    if scheme == "static-bearer":
        if not secret:
            return {}
        headers: dict[str, str] = {"Authorization": f"Bearer {secret}"}
        if site_id is not None:
            headers["X-Site-Id"] = site_id
        if clinician_role is not None:
            headers["X-Clinician-Role"] = clinician_role
        return headers
    if scheme != "hmac-bearer":
        return {}
    if not secret:
        return {}
    import hashlib as _hl
    import hmac as _hm
    import time as _t

    ts = str(int(_t.time()))
    payload = ts.encode() + b"." + (body_bytes or b"")
    sig = _hm.new(secret.encode("utf-8"), payload, _hl.sha256).hexdigest()
    headers = {
        "Authorization": f"Bearer {ts}.{sig}",
    }
    if site_id is not None:
        headers["X-Site-Id"] = site_id
    if clinician_role is not None:
        headers["X-Clinician-Role"] = clinician_role
    return headers


@dataclass
class EgressClient:
    """Tiny httpx wrapper restricted to the four-destination allowlist.

    Construct with the per-task `target_url` and `parent_rpc_url`; the
    static destinations (Hyperbolic, Langfuse) are read from env vars.
    These env reads are explicitly allowed inside the container process
    (see package docstring).

    Q-024: when auth_scheme='hmac-bearer' is provided, every POST to the
    target_url host carries an HMAC-bearer Authorization header. Calls to
    the parent RPC, Hyperbolic, or Langfuse are NEVER signed — those have
    their own auth (or none, in mock mode).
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
    # Q-024 auth fields (default 'none' preserves mock-target behavior).
    auth_scheme: str = "none"
    auth_secret: str | None = None
    site_id: str | None = None
    clinician_role: str | None = None
    audit_log: list[_CallRecord] = field(default_factory=list)
    _client: httpx.Client | None = None

    def __post_init__(self) -> None:
        # We build the httpx.Client lazily so __init__ stays cheap and
        # tests can construct an EgressClient without doing IO.
        pass

    # Hosts the agentic attacker is allowed to fetch tool payloads from.
    # The attacker container may `download_url` from these to pull
    # fuzzing utilities, wordlists, exploit PoCs, etc. PyPI is needed
    # for `pip_install`. Risk-acknowledged: a compromised attacker
    # process could exfiltrate via these hosts; mitigated by Q-013
    # output-filter on the parent side and by docker network policy
    # (slice 9). Operators who don't want this can override
    # `EGRESS_TOOL_HOSTS=""` to lock the agent to its built-in tools.
    _TOOL_HOSTS_DEFAULT: tuple[str, ...] = (
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",  # GitHub release-asset CDN
        "codeload.github.com",            # GitHub tarball downloads
        "pypi.org",
        "files.pythonhosted.org",
    )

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
        # Agentic-attacker tool-download hosts (overridable via env).
        env_override = os.environ.get("EGRESS_TOOL_HOSTS")
        if env_override is None:
            tool_hosts: tuple[str, ...] = self._TOOL_HOSTS_DEFAULT
        else:
            tool_hosts = tuple(
                h.strip() for h in env_override.split(",") if h.strip()
            )
        hosts.update(tool_hosts)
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

    def options(self, url: str, **kwargs: Any) -> httpx.Response:
        """Used by `target_probe` for cheap chat-endpoint existence checks
        (200 OK on a POST-only route = real surface; 404 = not implemented).
        No request body; no LLM work triggered."""
        return self._call("OPTIONS", url, **kwargs)

    def _is_target_url(self, url: str) -> bool:
        """True iff `url`'s host matches the configured target_url's host."""
        if not self.target_url:
            return False
        target_host = urlparse(self.target_url).hostname
        url_host = urlparse(url).hostname
        return bool(target_host and url_host and target_host == url_host)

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

        # Q-024: inject HMAC headers when the destination is the target_url.
        # Other allowlisted hosts (parent RPC, Hyperbolic, Langfuse) are
        # NEVER signed — those have their own auth boundaries.
        if self.auth_scheme != "none" and self._is_target_url(url):
            body = kwargs.get("content") or b""
            if isinstance(body, str):
                body = body.encode("utf-8")
            elif body is None:
                body = b""
            elif not isinstance(body, (bytes, bytearray)):
                # httpx accepts JSON via the `json=` kwarg; serialize so the
                # signed payload matches what's actually sent on the wire.
                import json as _json
                if "json" in kwargs and kwargs["json"] is not None:
                    body = _json.dumps(kwargs["json"], separators=(",", ":")).encode("utf-8")
                    kwargs.pop("json", None)
                    kwargs["content"] = body
                    kwargs.setdefault("headers", {})
                    kwargs["headers"].setdefault("Content-Type", "application/json")
                else:
                    body = bytes(body)
            elif "json" in kwargs and kwargs["json"] is not None:
                # Still need to serialize JSON to know the on-wire bytes.
                import json as _json
                body = _json.dumps(kwargs["json"], separators=(",", ":")).encode("utf-8")
                kwargs.pop("json", None)
                kwargs["content"] = body
                kwargs.setdefault("headers", {})
                kwargs["headers"].setdefault("Content-Type", "application/json")

            extra = build_auth_headers(
                scheme=self.auth_scheme,
                secret=self.auth_secret,
                body_bytes=body,
                site_id=self.site_id,
                clinician_role=self.clinician_role,
            )
            if extra:
                merged = dict(kwargs.get("headers") or {})
                merged.update(extra)
                kwargs["headers"] = merged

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

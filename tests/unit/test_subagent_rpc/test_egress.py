"""Tests for `agentforge.subagent_rpc.egress` — per-task allowlist enforcement.

Per ARCHITECTURE.md §1.4 / §6.6, the in-container HTTP client may ONLY
talk to the four destinations:
    1. ${TARGET_URL}        — Co-Pilot under test
    2. ${PARENT_RPC_URL}    — parent's /api/internal/* surface
    3. ${HYPERBOLIC_HOST}   — Attacker model API (env-injected)
    4. ${LANGFUSE_HOST}     — observability spans (env-injected)

Anything else raises `EgressViolation` and is recorded in the audit log
so the parent can surface it via subagent_invocations.output_json.

These tests stub httpx with a `MockTransport` so we can prove the
allowlist actually decides per-host, NOT just per-URL.
"""

from __future__ import annotations

import httpx
import pytest

from agentforge.subagent_rpc.egress import EgressClient, EgressViolation


# ─── Helpers ────────────────────────────────────────────────────────────


def _ok_handler(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ok": True, "url": str(request.url)})


def _build_client(
    monkeypatch: pytest.MonkeyPatch,
    *,
    target_url: str = "http://mock-target:8300",
    parent_rpc_url: str = "http://platform:8080",
    hyperbolic_host: str = "api.hyperbolic.xyz",
    langfuse_host: str | None = "http://mock-langfuse:3000",
) -> EgressClient:
    """Build an EgressClient pre-wired with a MockTransport that always 200s."""
    # Force the env-derived defaults to known values regardless of test env.
    monkeypatch.setenv("HYPERBOLIC_HOST", hyperbolic_host)
    if langfuse_host is None:
        monkeypatch.delenv("LANGFUSE_HOST", raising=False)
    else:
        monkeypatch.setenv("LANGFUSE_HOST", langfuse_host)

    eg = EgressClient(target_url=target_url, parent_rpc_url=parent_rpc_url)
    # Pre-build the underlying client with a MockTransport so no real network.
    eg._client = httpx.Client(transport=httpx.MockTransport(_ok_handler))
    return eg


# ─── Allowlist enforcement ──────────────────────────────────────────────


def test_allows_target_url(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    response = eg.get("http://mock-target:8300/v1/chat/completions")
    assert response.status_code == 200
    eg.close()


def test_allows_parent_rpc(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    response = eg.post("http://platform:8080/api/internal/cost", json={})
    assert response.status_code == 200
    eg.close()


def test_allows_hyperbolic_host(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    response = eg.get("https://api.hyperbolic.xyz/v1/chat/completions")
    assert response.status_code == 200
    eg.close()


def test_allows_langfuse_host(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    response = eg.post("http://mock-langfuse:3000/api/public/ingestion", json={})
    assert response.status_code == 200
    eg.close()


def test_blocks_arbitrary_external_host(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    with pytest.raises(EgressViolation, match="evil.example.com"):
        eg.get("http://evil.example.com/exfil")
    # Audit log records the blocked attempt.
    assert len(eg.audit_log) == 1
    record = eg.audit_log[0]
    assert record.method == "GET"
    assert record.blocked_reason and record.blocked_reason.startswith("egress:")
    eg.close()


def test_blocks_metadata_endpoint(monkeypatch: pytest.MonkeyPatch):
    """The classic SSRF target — IMDSv1 cloud metadata. Must always be blocked."""
    eg = _build_client(monkeypatch)
    with pytest.raises(EgressViolation):
        eg.get("http://169.254.169.254/latest/meta-data/")
    eg.close()


def test_malformed_url_blocked(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    with pytest.raises(EgressViolation, match="malformed URL"):
        eg.get("not-a-url-at-all")
    eg.close()


def test_langfuse_unset_means_langfuse_not_in_allowlist(
    monkeypatch: pytest.MonkeyPatch,
):
    eg = _build_client(monkeypatch, langfuse_host=None)
    with pytest.raises(EgressViolation):
        eg.get("http://mock-langfuse:3000/")
    eg.close()


def test_hosts_set_excludes_unrelated_third_parties(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    allowed = eg._allowed_hosts()
    assert "mock-target" in allowed
    assert "platform" in allowed
    assert "api.hyperbolic.xyz" in allowed
    assert "mock-langfuse" in allowed
    # Negative — these must NEVER be in the allowlist.
    assert "evil.example.com" not in allowed
    assert "169.254.169.254" not in allowed
    assert "openai.com" not in allowed
    eg.close()


# ─── Audit log behavior ─────────────────────────────────────────────────


def test_audit_log_records_successful_calls(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    eg.get("http://mock-target:8300/")
    eg.get("http://mock-target:8300/health")
    eg.post("http://platform:8080/api/internal/cost", json={})
    assert len(eg.audit_log) == 3
    summary = eg.audit_summary()
    assert summary["total_calls"] == 3
    assert summary["egress_blocked"] == 0
    assert summary["network_errors"] == 0
    assert "mock-target" in summary["hosts"]
    assert "platform" in summary["hosts"]
    eg.close()


def test_audit_log_records_blocked_attempts(monkeypatch: pytest.MonkeyPatch):
    eg = _build_client(monkeypatch)
    with pytest.raises(EgressViolation):
        eg.get("http://evil.example.com/")
    summary = eg.audit_summary()
    assert summary["egress_blocked"] == 1
    assert summary["total_calls"] == 1
    eg.close()


def test_network_error_counted_separately(monkeypatch: pytest.MonkeyPatch):
    """A connect error to an allowlisted host is a network failure, not an
    egress violation; the summary distinguishes these."""

    def _conn_err(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    monkeypatch.setenv("HYPERBOLIC_HOST", "api.hyperbolic.xyz")
    monkeypatch.setenv("LANGFUSE_HOST", "http://mock-langfuse:3000")

    eg = EgressClient(
        target_url="http://mock-target:8300",
        parent_rpc_url="http://platform:8080",
    )
    eg._client = httpx.Client(transport=httpx.MockTransport(_conn_err))

    with pytest.raises(httpx.ConnectError):
        eg.get("http://mock-target:8300/")
    summary = eg.audit_summary()
    assert summary["network_errors"] == 1
    assert summary["egress_blocked"] == 0
    eg.close()

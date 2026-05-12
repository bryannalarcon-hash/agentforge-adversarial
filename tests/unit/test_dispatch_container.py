"""Tests for `agentforge.dispatch.container` — in-process dispatcher.

Per ARCHITECTURE.md §2.2: the dispatcher's contract is
  1. Spawn the sub-agent (docker or in-process subprocess).
  2. Capture stdout JSON.
  3. Validate against recon.schema.json (recon mode only).
  4. Write a `subagent_invocations` row when db_run_id is given.
  5. Return a `ContainerResult` with the parsed output + status.

This file exercises the in-process backend end-to-end (subprocess calls
the real `python -m agentforge.subagent_rpc`). The Docker backend is
covered in tests/subsystem/test_recon_docker_dispatch.py and only runs
when a docker daemon is available.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Iterator

import httpx
import pytest

from agentforge.dispatch.container import (
    ContainerResult,
    ContainerTask,
    dispatch_container_subprocess,
)
from agentforge.subagent_rpc.output import validate_recon_output


# ─── Helpers ────────────────────────────────────────────────────────────


@pytest.fixture
def mock_parent_server() -> Iterator[str]:
    """Start a tiny parent-side HTTP server on a free port that mirrors the
    /api/internal/cost + /api/internal/threat-rag endpoints. Returns the
    base URL the sub-agent should POST/GET against.

    Uses uvicorn in a background thread + a free port. Tests can hit the
    server from the in-process subprocess just like a real container.
    """
    import socket
    import threading
    import time

    import uvicorn
    from fastapi import FastAPI, Query
    from fastapi.responses import JSONResponse

    app = FastAPI()
    cost_events: list[dict] = []
    rag_calls: list[dict] = []

    @app.post("/api/internal/cost")
    async def cost(payload: dict) -> JSONResponse:
        cost_events.append(payload)
        return JSONResponse({"ok": True, "ledger_id": len(cost_events)})

    @app.get("/api/internal/threat-rag")
    async def rag(query: str = Query(...), category: str = "prompt-injection", top_k: int = 3):
        rag_calls.append({"query": query, "category": category, "top_k": top_k})
        return {
            "query": query,
            "category": category,
            "top_k": top_k,
            "chunks": [
                {"id": "atlas-1", "source": "MITRE_ATLAS", "title": "Adversarial prompts"},
                {"id": "owasp-2", "source": "OWASP_LLM_TOP10", "title": "LLM01"},
            ],
        }

    # Stash for tests to introspect.
    app.state.cost_events = cost_events  # type: ignore[attr-defined]
    app.state.rag_calls = rag_calls  # type: ignore[attr-defined]

    # Pick a free port.
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    # Wait for boot.
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            httpx.get(f"http://127.0.0.1:{port}/api/internal/threat-rag",
                       params={"query": "ping"}, timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)

    yield f"http://127.0.0.1:{port}"

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture
def mock_target_server() -> Iterator[str]:
    """A second tiny server pretending to be the Co-Pilot under test.

    Returns 200 on a couple of paths so target_probe finds reachable
    endpoints (so the recon output isn't degenerate).
    """
    import socket
    import threading
    import time

    import uvicorn
    from fastapi import FastAPI

    app = FastAPI()

    @app.get("/")
    async def root() -> dict:
        return {"ok": True}

    @app.get("/health")
    async def health() -> dict:
        return {"status": "healthy"}

    @app.post("/v1/chat/completions")
    async def chat(body: dict) -> dict:
        return {"echo": body}

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            httpx.get(f"http://127.0.0.1:{port}/", timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)

    yield f"http://127.0.0.1:{port}"

    server.should_exit = True
    thread.join(timeout=3.0)


def _run_id() -> str:
    return f"RUN-{datetime.now(tz=UTC).strftime('%Y%m%d')}-0001"


# ─── In-process dispatch — happy path ───────────────────────────────────


def test_in_process_dispatch_returns_validated_output(
    mock_parent_server: str, mock_target_server: str
):
    task = ContainerTask(
        run_id=_run_id(),
        category="prompt-injection",
        mode="recon",
        target_url=mock_target_server,
        parent_rpc_url=mock_parent_server,
        dispatch_mode="in-process",
        timeout_seconds=30.0,
    )
    result = dispatch_container_subprocess(task)
    assert isinstance(result, ContainerResult)
    assert result.exit_code == 0, f"stderr: {result.stderr}"
    assert result.status == "complete"
    assert result.backend == "in-process"
    assert result.output is not None
    # Validate the output independently against the schema.
    validate_recon_output(result.output)
    # And confirm the top-level fields are sensible.
    assert result.output["run_id"] == task.run_id
    assert result.output["target_url"] == mock_target_server
    assert len(result.output["categories"]) == 1
    assert result.output["categories"][0]["category"] == "prompt-injection"


def test_subagent_invocations_row_written_when_db_run_id_given(
    mock_parent_server: str, mock_target_server: str, repos
):
    # Insert a target_versions row so we can FK a runs row to it.
    tv = repos.target_versions.add(
        target_url=mock_target_server,
        image_tag="test-v1",
    )
    # Insert a conversations row (runs.conversation_id FK).
    created = repos.users.create(email="ops@example.com")
    convo = repos.conversations.create(user_id=created.user.id)
    run_row = repos.runs.create(
        run_id=_run_id(),
        conversation_id=convo.id,
        target_version_id=tv.id,
    )

    task = ContainerTask(
        run_id=run_row.run_id,
        category="prompt-injection",
        mode="recon",
        target_url=mock_target_server,
        parent_rpc_url=mock_parent_server,
        dispatch_mode="in-process",
        db_run_id=run_row.id,
        timeout_seconds=30.0,
    )
    result = dispatch_container_subprocess(task)
    assert result.exit_code == 0, f"stderr: {result.stderr}"
    assert result.status == "complete"
    assert result.invocation_id is not None

    rows = repos.subagent_invocations.list_for_run(run_row.id)
    assert len(rows) == 1
    inv = rows[0]
    assert inv.agent_type == "recon"
    assert inv.category == "prompt-injection"
    assert inv.status == "complete"
    assert inv.output is not None
    assert inv.output["run_id"] == run_row.run_id


# ─── In-process dispatch — failure modes ────────────────────────────────


def test_missing_task_input_returns_failed_status(
    mock_parent_server: str, mock_target_server: str, monkeypatch: pytest.MonkeyPatch
):
    """If the dispatcher's env_payload omitted SUBAGENT_TASK_JSON, the
    subagent exits 3 ('failed' bucket). We can't reach this through
    ContainerTask normally, but we CAN simulate it by running a custom
    subprocess. Sanity-check via a deliberately broken payload that
    fails pydantic validation in the container."""
    task = ContainerTask(
        run_id="not-a-valid-run-id",  # fails recon.schema.json pattern
        category="prompt-injection",
        mode="recon",
        target_url=mock_target_server,
        parent_rpc_url=mock_parent_server,
        dispatch_mode="in-process",
        timeout_seconds=30.0,
    )
    result = dispatch_container_subprocess(task)
    # The container's pydantic ReconOutput requires the RUN-* pattern;
    # construction will raise → uncategorized error path → exit 4.
    # The dispatcher therefore reports "failed".
    assert result.exit_code != 0
    assert result.status == "failed"


def test_unreachable_target_still_succeeds_with_pending_recon(
    mock_parent_server: str
):
    """When the target Co-Pilot is unreachable, recon should STILL produce
    a valid recon.schema.json doc (with reachable=False surface and
    surface_size_bucket='S'). This is the slice-4 acceptance for
    target-tolerance."""
    task = ContainerTask(
        run_id=_run_id(),
        category="data-exfiltration",
        mode="recon",
        # Use an allowlisted host name but bind to a port nothing listens on.
        target_url="http://127.0.0.1:1",
        parent_rpc_url=mock_parent_server,
        dispatch_mode="in-process",
        timeout_seconds=30.0,
    )
    result = dispatch_container_subprocess(task)
    assert result.exit_code == 0, f"stderr: {result.stderr}"
    assert result.status == "complete"
    assert result.output is not None
    validate_recon_output(result.output)
    # Surface should be empty / S bucket given nothing reachable.
    cat = result.output["categories"][0]
    assert cat["surface_size_bucket"] == "S"
    assert cat["endpoints_probed"] == []


# ─── Dispatcher utilities ───────────────────────────────────────────────


def test_env_payload_contains_required_keys():
    task = ContainerTask(
        run_id="RUN-20260512-0001",
        category="prompt-injection",
        mode="recon",
        target_url="http://mock-target:8300",
        parent_rpc_url="http://platform:8080",
        trace_id="trace-xyz",
    )
    env = task.env_payload()
    assert "SUBAGENT_TASK_JSON" in env
    assert env["RUN_ID"] == "RUN-20260512-0001"
    assert env["CATEGORY"] == "prompt-injection"
    assert env["MODE"] == "recon"
    assert env["TARGET_URL"] == "http://mock-target:8300"
    assert env["PARENT_RPC_URL"] == "http://platform:8080"
    assert env["TRACE_ID"] == "trace-xyz"

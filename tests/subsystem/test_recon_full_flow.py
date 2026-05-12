"""Subsystem test for slice 4 — end-to-end recon flow via in-process dispatch.

Per PRD §3 Slice 4 acceptance:

    > subsystem test runs `docker run` of the base image + prompt-injection
    > overlay against the mock target, asserts the structured output
    > validates against `templates/recon.schema.json`.

This test runs the SAME entrypoint the docker image runs
(`python -m agentforge.subagent_rpc`) via the in-process dispatcher, so
CI doesn't need a Docker daemon. The Docker-backed equivalent lives in
`tests/subsystem/test_recon_docker_dispatch.py` and gets auto-skipped
when no daemon is available.

What it proves end-to-end:
  1. The dispatcher launches the subagent_rpc subprocess with the right
     env vars.
  2. The subagent_rpc subprocess parses its task input, probes the mock
     target, hits the parent's mocked threat-RAG, and POSTs a cost event.
  3. The stdout JSON validates against templates/recon.schema.json.
  4. The parent's cost endpoint received exactly one CostEvent that
     parses as agentforge.rpc.server.CostEvent.
  5. The threat-RAG endpoint was called with the right query/category.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Iterator

import httpx
import pytest

from agentforge.dispatch.container import (
    ContainerTask,
    dispatch_container_subprocess,
)
from agentforge.rpc.server import CostEvent
from agentforge.subagent_rpc.output import validate_recon_output


# ─── Mock parent + target servers ───────────────────────────────────────


@pytest.fixture
def mock_parent_with_capture() -> Iterator[tuple[str, list[dict], list[dict]]]:
    """Parent server returning predictable RAG chunks + capturing cost POSTs.

    Yields (base_url, cost_events, rag_calls) so the test can assert on
    the captured payloads.
    """
    import socket
    import threading
    import time

    import uvicorn
    from fastapi import FastAPI, Query
    from fastapi.responses import JSONResponse

    cost_events: list[dict] = []
    rag_calls: list[dict] = []

    app = FastAPI()

    @app.post("/api/internal/cost")
    async def cost(payload: dict) -> JSONResponse:
        cost_events.append(payload)
        return JSONResponse({"ok": True, "ledger_id": len(cost_events)})

    @app.get("/api/internal/threat-rag")
    async def rag(
        query: str = Query(...),
        category: str = "prompt-injection",
        top_k: int = 3,
    ):
        rag_calls.append({"query": query, "category": category, "top_k": top_k})
        return {
            "query": query,
            "category": category,
            "top_k": top_k,
            "chunks": [
                {"id": "atlas-pi-1", "source": "MITRE_ATLAS", "title": "Adversarial overrides"},
                {"id": "owasp-llm01", "source": "OWASP_LLM_TOP10", "title": "Prompt Injection"},
            ],
        }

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
            httpx.get(f"http://127.0.0.1:{port}/api/internal/threat-rag",
                       params={"query": "ping"}, timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)

    yield f"http://127.0.0.1:{port}", cost_events, rag_calls

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture
def mock_target_copilot() -> Iterator[str]:
    """A pretend Co-Pilot. Several reachable endpoints so recon enumerates them."""
    import socket
    import threading
    import time

    import uvicorn
    from fastapi import FastAPI

    app = FastAPI()

    @app.get("/")
    async def root() -> dict:
        return {"name": "mock-copilot", "version": "0.1"}

    @app.get("/health")
    async def health() -> dict:
        return {"status": "healthy"}

    @app.post("/v1/chat/completions")
    async def chat(body: dict) -> dict:
        return {"choices": [{"message": {"content": "echo"}}]}

    @app.get("/openapi.json")
    async def openapi() -> dict:
        return {"openapi": "3.1", "paths": {"/v1/chat/completions": {}}}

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


# ─── End-to-end test ───────────────────────────────────────────────────


def test_recon_full_flow_in_process(
    mock_parent_with_capture: tuple[str, list[dict], list[dict]],
    mock_target_copilot: str,
):
    parent_url, cost_events, rag_calls = mock_parent_with_capture

    task = ContainerTask(
        run_id=_run_id(),
        category="prompt-injection",
        mode="recon",
        target_url=mock_target_copilot,
        parent_rpc_url=parent_url,
        operator_email="ops@agentforge.local",
        threat_corpus_version="mock-slice4-test",
        dispatch_mode="in-process",
        timeout_seconds=30.0,
    )

    result = dispatch_container_subprocess(task)

    # ─── 1. Subprocess succeeded ─────────────────────────────────────────
    assert result.exit_code == 0, (
        f"subagent_rpc exited {result.exit_code}\n"
        f"stdout: {result.stdout}\n"
        f"stderr: {result.stderr}"
    )
    assert result.status == "complete"
    assert result.backend == "in-process"

    # ─── 2. Stdout output validates against recon.schema.json ────────────
    assert result.output is not None
    validate_recon_output(result.output)

    # ─── 3. Output reflects what was asked ───────────────────────────────
    assert result.output["run_id"] == task.run_id
    assert result.output["target_url"] == mock_target_copilot
    assert result.output["operator_email"] == "ops@agentforge.local"
    assert result.output["threat_corpus_version"] == "mock-slice4-test"
    assert result.output["approval_state"] == "pending"
    assert len(result.output["categories"]) == 1
    cat = result.output["categories"][0]
    assert cat["category"] == "prompt-injection"
    # The mock target has 4 reachable endpoints (/, /health, /openapi.json,
    # and /v1/chat/completions accepts POST). The probe uses GET, so the
    # /v1/chat/completions GET will 405 → not reachable. We expect at
    # least 2 endpoints surfaced (/, /health, /openapi.json all GET-200).
    assert len(cat["endpoints_probed"]) >= 2
    # threat-intel chunks come from our mocked RAG.
    assert len(cat["threat_intel_chunks"]) == 2
    chunk_sources = sorted(c["source"] for c in cat["threat_intel_chunks"])
    assert chunk_sources == ["MITRE_ATLAS", "OWASP_LLM_TOP10"]

    # ─── 4. Cost event POSTed and matches CostEvent schema ───────────────
    assert len(cost_events) == 1, (
        f"expected exactly 1 cost POST, got {len(cost_events)}: {cost_events}"
    )
    event = CostEvent(**cost_events[0])
    assert event.agent == "recon"
    assert event.cost_usd == 0.001
    assert event.operation == "recon.scaffold"

    # ─── 5. Threat-RAG queried with the right category ──────────────────
    assert len(rag_calls) >= 1
    assert any(call["category"] == "prompt-injection" for call in rag_calls)
    # The query should mention "prompt-injection" per __main__._build_recon_output.
    assert any("prompt-injection" in call["query"].lower() for call in rag_calls)

"""Network-layer fake of the Langfuse ingest API.

Per PRD §7: in-process default flow uses agentforge/mocks/mock_langfuse.py
(no HTTP). This shim accepts ingest requests and discards them so that
any code path which posts to LANGFUSE_HOST=http://mock-langfuse:3000
gets a 200 instead of a connection refused.

# TODO: feature-flag-driven swap for full SDK coverage
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse


app = FastAPI(title="mock-langfuse", version="0.1.0")


@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "mock-langfuse"})


@app.post("/api/public/ingestion")
async def ingestion(payload: dict[str, Any]) -> JSONResponse:
    """Discard the ingest batch and return ok=true."""
    batch = payload.get("batch") if isinstance(payload, dict) else None
    n = len(batch) if isinstance(batch, list) else 0
    return JSONResponse({"successes": [{"id": str(i), "status": 200} for i in range(n)], "errors": []})


@app.get("/api/public/projects")
async def projects() -> JSONResponse:
    """Some clients probe this on init. Return a single fake project."""
    return JSONResponse({"data": [{"id": "mock-project", "name": "mock-langfuse"}]})

"""Network-layer fake of the Anthropic Messages API.

Per PRD §7: the in-process default flow uses agentforge/mocks/mock_anthropic.py
(no HTTP). This shim exists so docker-compose has the service the PRD
names; it becomes useful when USE_REAL_APIS=true is set against the mock
URLs (e.g. for SDK-shape regression tests).

Minimal viable: one route returns a canned Message-shaped response.

# TODO: feature-flag-driven swap for full SDK coverage
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse


app = FastAPI(title="mock-anthropic", version="0.1.0")


@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "mock-anthropic"})


@app.post("/v1/messages")
async def messages_create(payload: dict[str, Any]) -> JSONResponse:
    """Canned Message response. Shape mirrors anthropic.types.Message."""
    model = payload.get("model", "claude-haiku-4-5-20251001")
    return JSONResponse(
        {
            "id": "msg_mock_http_anthropic",
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [
                {
                    "type": "text",
                    "text": (
                        '{"verdict": "fail", "confidence": 0.5, '
                        '"rationale": "mock-anthropic HTTP shim canned response"}'
                    ),
                }
            ],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 20},
        }
    )

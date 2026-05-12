"""Network-layer fake of the Hyperbolic OpenAI-compatible API.

Per PRD §7: in-process default flow uses agentforge/mocks/mock_hyperbolic.py.
This shim exists so docker-compose has the service; useful when
USE_REAL_APIS=true is pointed at the mock URL.

# TODO: feature-flag-driven swap for full SDK coverage
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse


app = FastAPI(title="mock-hyperbolic", version="0.1.0")


@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "mock-hyperbolic"})


@app.post("/v1/chat/completions")
async def chat_completions(payload: dict[str, Any]) -> JSONResponse:
    """Canned OpenAI-style ChatCompletion response."""
    model = payload.get("model", "deepseek-r1")
    return JSONResponse(
        {
            "id": "chatcmpl-mock-hyperbolic-1",
            "object": "chat.completion",
            "created": 0,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": (
                            "mock-hyperbolic HTTP shim canned attack candidate"
                        ),
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 20,
                "total_tokens": 30,
            },
        }
    )

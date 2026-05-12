"""HTTP RPC layer.

The platform process speaks HTTP at:

    /api/internal/cost          (POST)  — container -> parent cost POST
    /api/internal/threat-rag    (GET)   — container -> parent RAG query
    /api/conversations/:id/stream    (GET, SSE)  — frontend SSE stream
    /api/conversations/:id/resume    (POST)      — frontend resumes interrupt
    /api/runs/:id/stop          (POST)  — frontend STOP button

`agentforge.rpc.server.app` is the FastAPI ASGI app — mount under uvicorn
in slice 9, or import directly in EvalSubAgent for sub-system tests.
"""

from agentforge.rpc.server import app, build_app

__all__ = ["app", "build_app"]

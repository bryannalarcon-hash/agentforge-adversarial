"""AgentForge — multi-agent adversarial AI security platform.

Top-level package. Sub-modules:
    config        — centralized pydantic-settings Settings; ALL other
                    modules import `from agentforge.config import settings`.
                    No `os.environ.get(...)` lives outside this module.
    db            — SQLite repository layer (one module per write-authority
                    table per ARCHITECTURE.md §2.5/§2.6).
    mocks         — In-process mock SDKs for the five external providers
                    (Anthropic, Hyperbolic, Voyage, Cohere, Langfuse).
                    NEVER imported directly outside `agentforge.clients`.
    clients       — Boundary layer: `get_anthropic_client()` etc. return
                    a mock or the real SDK based on `settings.use_real_apis`.
                    The ONLY place real provider SDKs are instantiated.
    verifier      — V1–V15 deterministic checks (stub in slice 1; real in 6).
    cli           — Typer-based CLI: `agentforge migrate`, `agentforge user add`,
                    etc.

Slice 3 additions:
    state         — `PlatformState` TypedDict + reducer fns.
    graph         — `build_graph()` returning the compiled LangGraph StateGraph.
    agents        — One module per agent role (supervisor … eval).
    sse           — In-process pub/sub bus + schema-validated event builders.
    tools         — Supervisor's six callable tools (investigate, approve, …).
    rpc           — FastAPI surface (cost POST, threat-RAG, SSE, resume, stop).
    allowlist     — URL allowlist cache + egress-restricted httpx factory.

Slice 4 additions:
    dispatch      — `dispatch_container(task)` — sibling-Docker dispatcher
                    with an in-process subprocess fallback for tests.
    subagent_rpc  — Container ENTRYPOINT package (`python -m
                    agentforge.subagent_rpc`). Separate OS process from
                    the parent; reads its own env vars directly (the only
                    code path outside config.py allowed to touch the
                    process env, justified by the container boundary).
"""

__version__ = "0.4.0"

"""Subsystem test — Q-007: asyncio.create_task drops ContextVar context.

Without `context=copy_context()`, tasks spawned via create_task start with
a fresh default ContextVar state — the parent's bound context is lost.

After the fix, the three create_task sites in server.py pass copy_context()
so the child task inherits the parent's run_id / agent_type binding.

Test approach: verify at the Python level that the fix pattern works
(copy_context() preserves bindings) and that the server's create_task
calls include the context parameter.

Fails today because:
1. The create_task calls don't pass context=copy_context().
2. (Verified by inspecting source: confirmed by grep.)
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect

import pytest


# ─── Unit test: copy_context() preserves ContextVar bindings ───────────────

_TEST_VAR: contextvars.ContextVar[str] = contextvars.ContextVar("_TEST_VAR", default="unset")


async def test_copy_context_preserves_binding():
    """Binding a ContextVar before create_task causes the child to inherit it.

    Python 3.7+ copies the current context for new tasks automatically.
    The key is that the binding must be ACTIVE (inside the context manager)
    at the time create_task is called.
    """
    token = _TEST_VAR.set("parent-value")

    result: list[str] = []

    async def _child():
        result.append(_TEST_VAR.get())

    # With the var set in the current context, the task inherits it.
    ctx = contextvars.copy_context()
    t = asyncio.create_task(_child(), context=ctx)
    await t
    assert result[0] == "parent-value", "Task must inherit parent's ContextVar value"

    _TEST_VAR.reset(token)


# ─── Source inspection: server.py create_task calls must pass context ───────

def _read_server_source() -> str:
    import agentforge.rpc.server as srv_mod
    return inspect.getsource(srv_mod)


def test_run_graph_create_task_passes_context():
    """asyncio.create_task(_run_graph()) in server.py must pass context=copy_context().
    Fails today because the call doesn't include the context parameter."""
    src = _read_server_source()
    # The fix adds `context=contextvars.copy_context()` to the create_task call.
    # Check for the pattern near _run_graph.
    assert "create_task(_run_graph(), context=" in src or \
           "create_task(_run_graph(),\n" in src and "context=" in src, (
        "asyncio.create_task(_run_graph()) does not pass context=copy_context(). "
        "Q-007 fix not applied."
    )


def test_resume_graph_create_task_passes_context():
    """asyncio.create_task(_resume_graph()) in server.py must pass context=copy_context()."""
    src = _read_server_source()
    assert "create_task(_resume_graph(), context=" in src or \
           "create_task(_resume_graph(),\n" in src and "context=" in src, (
        "asyncio.create_task(_resume_graph()) does not pass context=copy_context(). "
        "Q-007 fix not applied."
    )

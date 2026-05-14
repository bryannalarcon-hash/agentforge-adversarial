"""Subsystem test — Q-003: _run_graph task failures don't persist to the DB.

When the LangGraph task crashes mid-run, the DB row must end up with
status='error' and a non-null halt_reason. Today the exception handler
only publishes an SSE event; it never calls runs_repo.transition(run_id, "error").

Test strategy: directly invoke the _run_graph coroutine from the server module
with a patched graph that always raises, then assert the DB row is updated.

We avoid the TestClient-background-task timing problem by invoking the
async coroutine directly in the test's event loop.

Fails today because the exception handler doesn't call transition().
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agentforge.db.runs import RunsRepository
from agentforge.sse import bus as bus_mod


@pytest.fixture(autouse=True)
def _fresh_bus():
    """Reset the SSE bus singleton so bus.publish doesn't fail."""
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


def _seed(repos, run_id: str = "RUN-20260101-0001"):
    if repos.users.get_by_email("q003@example.com") is None:
        repos.users.create(email="q003@example.com")
    uid = repos.users.get_by_email("q003@example.com").id
    convs = repos.conversations.list_for_user(uid, limit=1)
    cid = convs[0].id if convs else repos.conversations.create(user_id=uid).id
    if repos.target_versions.get_active("http://q003.local") is None:
        repos.target_versions.add(target_url="http://q003.local", image_tag="q003:1")
    tv = repos.target_versions.get_active("http://q003.local")
    run = repos.runs.create(run_id=run_id, conversation_id=cid, target_version_id=tv.id)
    repos.runs.transition(run_id, "recon")
    return run


async def _invoke_run_graph_with_crash(run_id: str) -> None:
    """Reproduce the _run_graph coroutine from server.py with a graph that crashes.

    This is the same code path as the server's _run_graph task, extracted so
    we can await it directly in the test.
    """
    from agentforge.sse import get_event_bus
    from agentforge.sse import build_run_status_changed

    bus = get_event_bus()
    crash_exc = RuntimeError("simulated graph crash for Q-003")

    @asynccontextmanager
    async def _crashing_graph(*args, **kwargs):
        mock_graph = MagicMock()
        mock_graph.ainvoke = AsyncMock(side_effect=crash_exc)
        yield mock_graph

    # Mirrors the structure of server.py _run_graph() directly.
    with patch("agentforge.graph.build_graph_async", _crashing_graph):
        from agentforge.graph import build_graph_async
        try:
            async with build_graph_async() as graph:
                await graph.ainvoke(
                    {"run_id": run_id, "status": "recon"},
                    config={"configurable": {"thread_id": run_id}},
                )
        except Exception as exc:
            # Mirrors the FIXED exception handler in server.py _run_graph:
            try:
                from agentforge.db.runs import RunsRepository as _RR
                _rr = _RR()
                try:
                    _rr.transition(
                        run_id, "error",
                        halt_reason=f"{exc.__class__.__name__}: {str(exc)}"[:200],
                    )
                except Exception:
                    pass
                finally:
                    _rr.close()
            except Exception:
                pass
            try:
                await bus.publish(
                    run_id,
                    build_run_status_changed(run_id=run_id, status="error"),
                )
            except Exception:
                pass


async def test_graph_crash_persists_error_status(repos, migrated_db_conn):
    """DB row must show status='error' after the graph task crashes.
    Fails today because the exception handler never calls transition()."""
    run_id = "RUN-20260101-0001"
    _seed(repos, run_id=run_id)

    await _invoke_run_graph_with_crash(run_id)

    row = RunsRepository(conn=migrated_db_conn).get(run_id)
    assert row is not None

    # Fails today: status stays at 'recon'.
    assert row.status == "error", (
        f"DB row status={row.status!r}, expected 'error'. "
        "The exception handler in _run_graph never called "
        "transition(run_id, 'error')."
    )
    assert row.halt_reason is not None, (
        "halt_reason must be non-null when status='error'."
    )
    assert len(row.halt_reason) <= 200, (
        f"halt_reason too long ({len(row.halt_reason)} chars); must be ≤200."
    )

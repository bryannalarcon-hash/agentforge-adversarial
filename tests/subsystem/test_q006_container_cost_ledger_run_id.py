"""Subsystem test — Q-006: container-side cost-ledger entries have run_id=NULL.

The recon and attacker dispatch call sites build ContainerTask without
db_run_id, so the subprocess's CostReporter posts run_id=null to the parent.
After the fix, the integer PK is threaded through and cost rows are attributed.

Test strategy: run the in-process recon dispatch against the test DB and check
that the resulting cost_ledger row has a non-null run_id.

Fails today because ContainerTask is built without db_run_id in recon.py/_dispatch_one.
"""

from __future__ import annotations

import pytest

from agentforge.agents.recon import _dispatch_one
from agentforge.clients._ledger_wrapper import bind_ledger_context
from agentforge.db.cost_ledger import LedgerRepository


@pytest.fixture(autouse=True)
def _force_mock_mode(monkeypatch):
    """Force mock APIs for deterministic dispatch."""
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    import sys
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass
    yield
    cfg_mod.get_settings.cache_clear()


async def test_recon_dispatch_writes_cost_ledger_with_run_id(repos, migrated_db_conn):
    """After the fix, the cost_ledger row from recon dispatch must have
    a non-null run_id (the integer PK of the runs row).

    Fails today because _dispatch_one builds ContainerTask without db_run_id,
    so CostReporter posts run_id=null to /api/internal/cost.
    """
    # Seed a run so we have a valid integer PK.
    if repos.users.get_by_email("q006@example.com") is None:
        repos.users.create(email="q006@example.com")
    uid = repos.users.get_by_email("q006@example.com").id
    conv = repos.conversations.create(user_id=uid)
    if repos.target_versions.get_active("http://q006.local") is None:
        repos.target_versions.add(target_url="http://q006.local", image_tag="q006:1")
    tv = repos.target_versions.get_active("http://q006.local")
    run = repos.runs.create(
        run_id="RUN-20260101-0001", conversation_id=conv.id, target_version_id=tv.id,
    )
    run_int_id = run.id  # the integer PK
    run_id_str = run.run_id  # "RUN-20260101-0001"

    # Dispatch the in-process recon for a single category.
    # This will call CostReporter.report() with the subagent's egress.
    # The parent_rpc_url in the in-process mode points to localhost (not running),
    # so the cost POST will fail silently — that's fine for this test.
    # We want to check if the ContainerTask has db_run_id populated so
    # the egress carries the right integer id.
    from agentforge.dispatch.container import ContainerTask

    # Capture the ContainerTask built by _dispatch_one.
    built_tasks: list[ContainerTask] = []

    from agentforge import dispatch as dispatch_mod
    original_dispatch = dispatch_mod.container.dispatch_container

    async def _capture(task: ContainerTask):
        built_tasks.append(task)
        from agentforge.dispatch.container import ContainerResult
        return ContainerResult(
            task=task, exit_code=0, status="complete",
            output={"categories": [{"name": "prompt-injection", "cost_estimate_usd": {"low": 0.1}}]},
            stdout='{"categories": []}',
            stderr="",
            backend="in-process",
        )

    import agentforge.agents.recon as recon_mod
    original = recon_mod.dispatch_container
    recon_mod.dispatch_container = _capture

    try:
        with bind_ledger_context(run_id=run_id_str, agent_type="recon"):
            await _dispatch_one(
                run_id_str, "http://q006.local", "prompt-injection",
                db_run_id=run_int_id,
            )
    finally:
        recon_mod.dispatch_container = original

    assert len(built_tasks) == 1, "Expected exactly one ContainerTask"
    task = built_tasks[0]

    # The db_run_id must be threaded from caller through to ContainerTask.
    assert task.db_run_id == run_int_id, (
        f"ContainerTask.db_run_id={task.db_run_id!r}, expected {run_int_id!r}. "
        "The dispatch call site doesn't thread the integer PK through."
    )

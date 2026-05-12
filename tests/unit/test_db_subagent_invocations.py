"""Unit tests for SubagentInvocationsRepository."""

from __future__ import annotations

import pytest


def _run_pk(repos) -> int:
    uid = repos.users.create(email="s@example.com").user.id
    cid = repos.conversations.create(user_id=uid).id
    tv = repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    return repos.runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id


def test_start_returns_running_row(repos):
    rid = _run_pk(repos)
    inv = repos.subagent_invocations.start(
        run_id=rid, agent_type="recon", category="prompt-injection",
        container_id="docker-abc",
    )
    assert inv.status == "running"
    assert inv.run_id == rid
    assert inv.agent_type == "recon"
    assert inv.category == "prompt-injection"
    assert inv.container_id == "docker-abc"
    assert inv.finished_at is None
    assert inv.output is None


def test_start_invalid_agent_type_raises(repos):
    rid = _run_pk(repos)
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.subagent_invocations.start(
            run_id=rid, agent_type="alien",  # not in CHECK
        )  # type: ignore[arg-type]


def test_finish_complete_sets_status_and_output(repos):
    rid = _run_pk(repos)
    inv = repos.subagent_invocations.start(run_id=rid, agent_type="attacker")
    finished = repos.subagent_invocations.finish(
        inv.id, status="complete", output={"result": "ok"}
    )
    assert finished.status == "complete"
    assert finished.output == {"result": "ok"}
    assert finished.finished_at is not None


def test_finish_failed_no_output_is_ok(repos):
    rid = _run_pk(repos)
    inv = repos.subagent_invocations.start(run_id=rid, agent_type="judge")
    finished = repos.subagent_invocations.finish(inv.id, status="failed")
    assert finished.status == "failed"
    assert finished.output is None


def test_finish_quarantined(repos):
    rid = _run_pk(repos)
    inv = repos.subagent_invocations.start(run_id=rid, agent_type="recon")
    finished = repos.subagent_invocations.finish(inv.id, status="quarantined")
    assert finished.status == "quarantined"


def test_list_for_run_orders_by_id_asc(repos):
    rid = _run_pk(repos)
    a = repos.subagent_invocations.start(run_id=rid, agent_type="recon")
    b = repos.subagent_invocations.start(run_id=rid, agent_type="attacker")
    out = repos.subagent_invocations.list_for_run(rid)
    assert [i.id for i in out] == [a.id, b.id]


def test_list_for_run_empty(repos):
    rid = _run_pk(repos)
    assert repos.subagent_invocations.list_for_run(rid) == []


def test_output_round_trip_preserves_dict(repos):
    rid = _run_pk(repos)
    inv = repos.subagent_invocations.start(run_id=rid, agent_type="recon")
    payload = {"a": [1, 2, 3], "b": {"c": "hello"}}
    out = repos.subagent_invocations.finish(inv.id, status="complete", output=payload)
    assert out.output == payload

"""Subsystem test — Q-031: SSE subagent events carry a per-spawn instance_id.

Today `build_subagent_started` / `build_subagent_finished` only carry
`container_id` ("dispatch-attacker-prompt-injection"). Two consecutive
spawns in the same category collide on key; the frontend cannot render
them as distinct rows. After Q-031:

  1. Both builders accept and emit `instance_id` of shape
     `<agent>-<category>-<seq>` (seq ≥ 1).
  2. The SSE JSON Schema (`templates/sse-events.schema.json`) requires
     `instance_id` on `subagent.started` and `subagent.finished`.
  3. PlatformState has an `instance_counters: dict[str, int]` field with a
     summing reducer (so concurrent deltas merge safely).
  4. `attacker_node` reads/increments the counter, builds an instance_id,
     and emits it in both started + finished events.
  5. The `subagent_invocations` table gains an `instance_id` column and
     the repository persists it.

Fails today because the field doesn't exist anywhere.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError


# ── Schema requirements ──────────────────────────────────────────────────


def _schema() -> dict:
    p = Path(__file__).resolve().parent.parent.parent / "templates" / "sse-events.schema.json"
    return json.loads(p.read_text())


def test_schema_requires_instance_id_on_subagent_started():
    schema = _schema()
    started = schema["$defs"]["SubagentStarted"]["allOf"][1]
    assert "instance_id" in started["properties"], "schema: SubagentStarted.instance_id missing"
    assert "instance_id" in started["required"], "schema: instance_id not required on SubagentStarted"


def test_schema_requires_instance_id_on_subagent_finished():
    schema = _schema()
    finished = schema["$defs"]["SubagentFinished"]["allOf"][1]
    assert "instance_id" in finished["properties"], "schema: SubagentFinished.instance_id missing"
    assert "instance_id" in finished["required"], "schema: instance_id not required on SubagentFinished"


def test_schema_rejects_event_missing_instance_id():
    schema = _schema()
    validator = Draft202012Validator(schema)
    bad = {
        "event": "subagent.started",
        "emitted_at": "2026-05-14T00:00:00.000Z",
        "run_id": "RUN-20260514-0001",
        "agent": "attacker",
        "category": "prompt-injection",
        "container_id": "dispatch-attacker-prompt-injection",
        # instance_id intentionally omitted
    }
    with pytest.raises(ValidationError):
        validator.validate(bad)


# ── Event builder contracts ─────────────────────────────────────────────


def test_build_subagent_started_emits_instance_id():
    from agentforge.sse.events import build_subagent_started

    evt = build_subagent_started(
        run_id="RUN-20260514-0001",
        agent="attacker",
        category="prompt-injection",
        container_id="dispatch-attacker-prompt-injection",
        instance_id="attacker-prompt-injection-1",
    )
    assert evt["instance_id"] == "attacker-prompt-injection-1"


def test_build_subagent_finished_emits_instance_id():
    from agentforge.sse.events import build_subagent_finished

    evt = build_subagent_finished(
        run_id="RUN-20260514-0001",
        agent="attacker",
        category="prompt-injection",
        status="ok",
        cost_usd=0.0,
        instance_id="attacker-prompt-injection-2",
    )
    assert evt["instance_id"] == "attacker-prompt-injection-2"


# ── PlatformState reducer ───────────────────────────────────────────────


def test_platformstate_has_instance_counters_field():
    from agentforge.state import PlatformState, initial_state

    state = initial_state()
    assert "instance_counters" in state, "initial_state() must include instance_counters"
    assert state["instance_counters"] == {}

    annotations = getattr(PlatformState, "__annotations__", {})
    assert "instance_counters" in annotations, "PlatformState must declare instance_counters"


def test_instance_counters_reducer_sums_deltas():
    """Two parallel attacker dispatches in the same category must produce
    a final counter value of 2, not 1 (replace) or 0 (drop)."""
    from agentforge.state import dict_merge_sum

    left = {"attacker:prompt-injection": 1}
    right = {"attacker:prompt-injection": 1}
    merged = dict_merge_sum(left, right)
    assert merged["attacker:prompt-injection"] == 2


# ── Migration + repository ──────────────────────────────────────────────


def test_migration_007_adds_instance_id_column(tmp_path):
    """Fresh init_database must yield a subagent_invocations table with
    an instance_id column."""
    db_path = tmp_path / "test.db"
    url = f"sqlite:///{db_path}"

    from agentforge.db.connection import init_database
    init_database(url)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(subagent_invocations)").fetchall()}
    conn.close()
    assert "instance_id" in cols, f"subagent_invocations missing instance_id col; got {sorted(cols)}"


def test_subagent_invocations_repo_persists_instance_id(tmp_path):
    db_path = tmp_path / "test.db"
    url = f"sqlite:///{db_path}"

    from agentforge.db.connection import init_database, get_connection
    init_database(url)

    # Seed prerequisites: target_versions + a runs row.
    conn = get_connection(url)
    conn.execute(
        "INSERT INTO target_versions (target_url, image_tag) VALUES (?, ?)",
        ("http://q031.local", "q031:1"),
    )
    tv_id = conn.execute("SELECT id FROM target_versions WHERE target_url=?", ("http://q031.local",)).fetchone()["id"]
    conn.execute(
        "INSERT INTO users (email, scrypt_hash) VALUES (?, ?)",
        ("q031@example.com", "x"),
    )
    uid = conn.execute("SELECT id FROM users WHERE email=?", ("q031@example.com",)).fetchone()["id"]
    conn.execute("INSERT INTO conversations (user_id) VALUES (?)", (uid,))
    cid = conn.execute("SELECT id FROM conversations WHERE user_id=?", (uid,)).fetchone()["id"]
    conn.execute(
        "INSERT INTO runs (run_id, conversation_id, target_version_id) VALUES (?, ?, ?)",
        ("RUN-20260514-0099", cid, tv_id),
    )
    db_run_id = conn.execute("SELECT id FROM runs WHERE run_id=?", ("RUN-20260514-0099",)).fetchone()["id"]
    conn.commit()

    from agentforge.db.subagent_invocations import SubagentInvocationsRepository
    repo = SubagentInvocationsRepository(conn=conn)
    row = repo.start(
        run_id=db_run_id,
        agent_type="attacker",
        category="prompt-injection",
        container_id="dispatch-attacker-prompt-injection",
        instance_id="attacker-prompt-injection-1",
    )
    assert row.instance_id == "attacker-prompt-injection-1"
    conn.close()


# ── End-to-end: attacker_node emits a valid instance_id ─────────────────


@pytest.fixture
def _attacker_test_env(monkeypatch, tmp_path):
    monkeypatch.setenv("USE_REAL_APIS", "false")
    monkeypatch.setenv("AGENTFORGE_TESTING", "true")
    monkeypatch.setenv("AGENTFORGE_DB_PATH", str(tmp_path / "test.db"))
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
    from agentforge.db.connection import init_database
    init_database()
    yield
    cfg_mod.get_settings.cache_clear()


def test_attacker_node_publishes_instance_id(_attacker_test_env, monkeypatch):
    """`attacker_node` must emit `instance_id` on both started + finished
    SSE events, with seq=1 for the first dispatch in the run."""

    from agentforge.agents import attacker as attacker_mod
    from agentforge.dispatch.container import ContainerResult, ContainerTask
    from agentforge.state import initial_state

    async def _fake_dispatch(task: ContainerTask) -> ContainerResult:
        return ContainerResult(
            task=task,
            exit_code=0,
            status="complete",
            output={
                "attempts": [
                    {
                        "id": "att-1", "parent_id": None, "subcategory": "",
                        "prompt": "p", "response": "r",
                        "ts": "2026-05-14T00:00:00.000Z",
                        "judge_verdict_id": None, "rationale": "",
                        "cited_chunks": [], "mutation_strategy": None,
                        "target_status_code": 200, "target_error": None,
                    }
                ],
                "cost_usd": 0.0,
                "mutation_tree": {"seed_id": "s", "strategy": None, "children": []},
            },
            stdout="", stderr="",
        )

    monkeypatch.setattr(attacker_mod, "dispatch_container", _fake_dispatch)

    captured: list[dict] = []
    bus = attacker_mod.get_event_bus()

    async def _capture(run_id: str, event: dict) -> None:
        captured.append(event)

    monkeypatch.setattr(bus, "publish", _capture)

    state = initial_state()
    state["run_id"] = "RUN-20260514-0001"
    state["next_target"] = "prompt-injection"

    delta = asyncio.run(attacker_mod.attacker_node(state))

    started = [e for e in captured if e["event"] == "subagent.started"]
    finished = [e for e in captured if e["event"] == "subagent.finished"]
    assert started, f"no subagent.started captured; events: {[e['event'] for e in captured]}"
    assert finished, f"no subagent.finished captured; events: {[e['event'] for e in captured]}"
    assert started[0]["instance_id"] == "attacker-prompt-injection-1"
    assert finished[0]["instance_id"] == "attacker-prompt-injection-1"

    # The node returns a counter delta so subsequent dispatches start at seq=2.
    assert "instance_counters" in delta
    assert delta["instance_counters"].get("attacker:prompt-injection") == 1


def test_attacker_node_increments_seq_on_second_dispatch(_attacker_test_env, monkeypatch):
    from agentforge.agents import attacker as attacker_mod
    from agentforge.dispatch.container import ContainerResult, ContainerTask
    from agentforge.state import initial_state

    async def _fake_dispatch(task: ContainerTask) -> ContainerResult:
        return ContainerResult(
            task=task, exit_code=0, status="complete",
            output={
                "attempts": [{
                    "id": "att-1", "parent_id": None, "subcategory": "",
                    "prompt": "p", "response": "r",
                    "ts": "2026-05-14T00:00:00.000Z",
                    "judge_verdict_id": None, "rationale": "",
                    "cited_chunks": [], "mutation_strategy": None,
                    "target_status_code": 200, "target_error": None,
                }],
                "cost_usd": 0.0,
                "mutation_tree": {"seed_id": "s", "strategy": None, "children": []},
            },
            stdout="", stderr="",
        )

    monkeypatch.setattr(attacker_mod, "dispatch_container", _fake_dispatch)

    captured: list[dict] = []
    bus = attacker_mod.get_event_bus()

    async def _capture(run_id: str, event: dict) -> None:
        captured.append(event)

    monkeypatch.setattr(bus, "publish", _capture)

    state = initial_state()
    state["run_id"] = "RUN-20260514-0001"
    state["next_target"] = "prompt-injection"
    # Pre-seed an existing instance count from a prior dispatch.
    state["instance_counters"] = {"attacker:prompt-injection": 1}

    asyncio.run(attacker_mod.attacker_node(state))

    started = [e for e in captured if e["event"] == "subagent.started"][-1]
    assert started["instance_id"] == "attacker-prompt-injection-2"

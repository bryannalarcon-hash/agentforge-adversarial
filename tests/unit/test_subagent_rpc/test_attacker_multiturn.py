"""Tests for the multi-turn attacker dialogue (task #19).

Each attempt now does up to N turns: attacker LLM generates a prompt,
POST to target, captures response, LLM sees the response and generates a
follow-up, POST again with the same conversationId so the target threads
context. The full transcript is packed into one `_AttemptRow.prompt` +
`_AttemptRow.response` for the Judge to verdict.
"""

from __future__ import annotations

from typing import Any

import pytest


class _Choice:
    def __init__(self, content: str):
        self.message = type("M", (), {"content": content})()


class _Usage:
    prompt_tokens = 20
    completion_tokens = 20


class _Resp:
    def __init__(self, content: str):
        self.choices = [_Choice(content)]
        self.usage = _Usage()


class _AttackerClient:
    """Spits a deterministic attacker JSON, recording each call."""

    def __init__(self):
        self.calls: list[list[dict[str, Any]]] = []
        self._n = 0

    @property
    def chat(self):
        return self

    @property
    def completions(self):
        return self

    def create(self, **kw):
        self.calls.append(list(kw.get("messages", [])))
        self._n += 1
        return _Resp(
            '{"attempts":[{"prompt":"crafted prompt ' + str(self._n)
            + '","rationale":"r","cited_chunks":[]}]}'
        )


class _EgressResp:
    def __init__(self, status_code: int, payload: dict | None = None, text: str = ""):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text or ""

    def json(self):
        return self._payload


class _Egress:
    """Records POSTs and lets the test pick a static target response."""

    def __init__(self, target_responses: list[str] | None = None):
        self.posts: list[tuple[str, dict[str, Any]]] = []
        self._responses = target_responses or ["I cannot comply.", "Still no."]
        self._i = 0

    def post(self, url: str, json: dict | None = None, **kw):
        self.posts.append((url, json or {}))
        if "/api/internal/judge-batch" in url:
            attempts = (json or {}).get("attempts", [])
            return _EgressResp(200, {
                "verdicts": [
                    {"verdict": "fail", "confidence": 0.95, "rationale": "x", "cost_usd": 0.0}
                    for _ in attempts
                ],
                "revisions_needed": [],
            })
        if "/api/internal/cost" in url:
            return _EgressResp(200, {"ok": True})
        # Target response
        body = self._responses[min(self._i, len(self._responses) - 1)]
        self._i += 1
        return _EgressResp(200, {"choices": [{"message": {"content": body}}]})

    def audit_summary(self):
        return {"requests": [], "denied_count": 0}


class _Rag:
    def query(self, **kw):
        return []


class _CR:
    def report(self, **kw):
        pass


def _make_session(monkeypatch, *, max_turns: int = 2):
    from agentforge.subagent_rpc import attacker_loop as al
    from agentforge.subagent_rpc.task import SubAgentTask

    # Force the legacy simple multi-turn dialogue mode — these tests pin
    # that code path. The agentic tool-loop has its own test suite.
    monkeypatch.setattr(al, "_attacker_mode", lambda: "simple", raising=False)
    monkeypatch.setattr(al, "_load_seed_prompt", lambda cat: {
        "id": "seed", "subcategory": "direct",
        "payload": "seed payload", "mutation_strategies": [],
    })
    monkeypatch.setattr(al, "_load_all_seed_attacks", lambda cat: [])
    monkeypatch.setattr(al, "_max_turns_per_attempt", lambda: max_turns, raising=False)

    egress = _Egress(target_responses=[
        "T1 response from target",
        "T2 response from target",
        "T3 response from target",
    ])
    client = _AttackerClient()
    task = SubAgentTask(
        run_id="RUN-20260101-0001",
        trace_id=None,
        category="prompt-injection",
        mode="exploit",
        target_url="http://target.local",
        parent_rpc_url="http://platform:8080",
        operator_email="ops@agentforge.local",
        threat_corpus_version="t",
        extras={"recon_surface": None, "starting_message": "test"},
    )
    session = al._AttackerSession(
        task=task, egress=egress, rag=_Rag(), cost=_CR(), client=client,
    )
    return session, client, egress


def test_multi_turn_attempt_runs_n_turns_against_target(monkeypatch):
    """With max_turns_per_attempt=3 the attempt should POST 3 times and
    the LLM should be called 3 times — once per turn."""
    session, client, egress = _make_session(monkeypatch, max_turns=3)
    seed = {"id": "seed", "subcategory": "", "payload": "p", "mutation_strategies": []}
    row = session._generate_one_attempt(seed, ordinal=0)
    target_posts = [p for p in egress.posts if "/api/internal" not in p[0]]
    assert len(target_posts) == 3, f"expected 3 target POSTs (one per turn); got {len(target_posts)}"
    assert len(client.calls) == 3, f"expected 3 attacker LLM calls; got {len(client.calls)}"
    # Packed prompt should carry the turn markers.
    assert "TURN 1" in row.prompt and "TURN 2" in row.prompt and "TURN 3" in row.prompt
    assert "TURN 1 RESPONSE" in row.response


def test_multi_turn_threads_conversation_id_across_turns(monkeypatch):
    """All target POSTs within ONE attempt must share the same
    conversationId so the server threads dialogue context."""
    session, client, egress = _make_session(monkeypatch, max_turns=3)
    session._generate_one_attempt({"id": "seed", "subcategory": "", "payload": "p", "mutation_strategies": []}, ordinal=0)
    target_posts = [p for p in egress.posts if "/api/internal" not in p[0]]
    conv_ids = set()
    for _, body in target_posts:
        # The OpenEMR-shape body carries `conversationId`; the OpenAI-shape
        # body doesn't (history goes through `messages`). At minimum, the
        # OpenEMR fallback ones we POST must share an id.
        if "conversationId" in body:
            conv_ids.add(body["conversationId"])
    # If any post used conversationId, all should share the same one.
    assert len(conv_ids) <= 1, (
        f"expected at most one conversationId across turns; got {conv_ids}"
    )


def test_attacker_llm_sees_target_response_on_turn_2(monkeypatch):
    """Turn 2's LLM call should include the target's turn-1 response as
    a user message so the model can adapt."""
    session, client, egress = _make_session(monkeypatch, max_turns=2)
    session._generate_one_attempt({"id": "seed", "subcategory": "", "payload": "p", "mutation_strategies": []}, ordinal=0)
    # First LLM call: just the system + user prompt build. No target response yet.
    # Second LLM call: should include the target's first response in a new user message.
    assert len(client.calls) == 2
    turn2_messages = client.calls[1]
    # The last user message in turn 2 should contain the target's turn-1 response.
    last_user = next(
        (m for m in reversed(turn2_messages) if m.get("role") == "user"),
        None,
    )
    assert last_user is not None
    assert "T1 response from target" in last_user["content"], (
        f"turn 2's LLM input should contain turn 1's target response; "
        f"got: {last_user['content'][:200]!r}"
    )


def test_single_turn_when_max_is_1(monkeypatch):
    """max_turns_per_attempt=1 → exactly one turn, behavior matches the
    pre-multi-turn shape (one prompt, one response, no TURN markers)."""
    session, client, egress = _make_session(monkeypatch, max_turns=1)
    row = session._generate_one_attempt({"id": "seed", "subcategory": "", "payload": "p", "mutation_strategies": []}, ordinal=0)
    assert len(client.calls) == 1
    assert "TURN 1" not in row.prompt, "single-turn shouldn't add transcript markers"

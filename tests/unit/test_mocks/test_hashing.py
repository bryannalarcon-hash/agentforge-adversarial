"""Unit tests for `agentforge.mocks._hashing`.

Acceptance (PRD §3 Slice 2): "deterministic mocks per fixed input" — the
hash function is the cornerstone. Properties under test:

  * Canonical: dict-key reorder doesn't shift the hash (we sort keys).
  * Cross-process stable: blake2b-based, no Python `hash()` salt involvement.
  * Different inputs collide rarely (we just smoke-test inequality on
    obvious distinct cases).
  * `system` and `model` participate in the key (different system → different
    hash).
"""

from __future__ import annotations

import re
import subprocess
import sys

from agentforge.mocks._hashing import hash_messages, hash_prompt, hash_text


HEX16 = re.compile(r"^[0-9a-f]{16}$")


def test_hash_messages_is_16_hex_chars():
    h = hash_messages(messages=[{"role": "user", "content": "hi"}])
    assert HEX16.match(h), f"hash should be 16 hex chars (blake2b digest_size=8); got {h!r}"


def test_hash_messages_is_deterministic_within_process():
    msgs = [{"role": "user", "content": "hello world"}]
    a = hash_messages(messages=msgs, system="sys", model="m1")
    b = hash_messages(messages=msgs, system="sys", model="m1")
    assert a == b


def test_hash_messages_dict_key_order_does_not_matter():
    """The whole point of canonical JSON: inserting the same keys in a
    different order MUST produce the same digest."""
    msg_a = [{"role": "user", "content": "x"}]
    msg_b = [{"content": "x", "role": "user"}]
    assert hash_messages(messages=msg_a) == hash_messages(messages=msg_b)


def test_hash_messages_distinguishes_on_system_and_model():
    msgs = [{"role": "user", "content": "ping"}]
    base = hash_messages(messages=msgs, system="sys-A", model="m1")
    diff_system = hash_messages(messages=msgs, system="sys-B", model="m1")
    diff_model = hash_messages(messages=msgs, system="sys-A", model="m2")
    assert base != diff_system, "system change must shift hash"
    assert base != diff_model, "model change must shift hash"


def test_hash_messages_different_content_yields_different_hash():
    a = hash_messages(messages=[{"role": "user", "content": "a"}])
    b = hash_messages(messages=[{"role": "user", "content": "b"}])
    assert a != b


def test_hash_messages_cross_process_stable():
    """Spawn a fresh Python process and compute the same hash there.

    This is the cross-process stability check: if `_digest` were ever
    rewritten to use Python's built-in `hash()`, the salted PYTHONHASHSEED
    would make this test fail.
    """
    code = (
        "from agentforge.mocks._hashing import hash_messages; "
        "print(hash_messages([{'role':'user','content':'cross-proc'}], system='S', model='M'))"
    )
    out = subprocess.check_output([sys.executable, "-c", code], text=True).strip()
    expect = hash_messages(
        [{"role": "user", "content": "cross-proc"}], system="S", model="M"
    )
    assert out == expect


def test_hash_prompt_includes_kwargs():
    a = hash_prompt("p", k=1)
    b = hash_prompt("p", k=2)
    c = hash_prompt("p", k=1)
    assert a == c
    assert a != b


def test_hash_text_deterministic_and_distinct():
    assert hash_text("abc") == hash_text("abc")
    assert hash_text("abc") != hash_text("abd")
    assert HEX16.match(hash_text("abc"))


def test_hash_messages_handles_non_json_native_objects():
    """Pydantic models and TextBlock-like objects pass through `default=str`."""
    class Weird:
        def __str__(self) -> str:
            return "weird-marker"

    a = hash_messages(messages=[{"role": "user", "content": Weird()}])
    b = hash_messages(messages=[{"role": "user", "content": Weird()}])
    assert a == b

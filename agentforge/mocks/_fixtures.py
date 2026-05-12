"""Fixture loader + recorder helpers.

Two entry points:

  * `load_fixtures(module_path: str) -> dict[str, Any]`
        Returns the `RESPONSES` dict from a `agentforge.mocks.fixtures.<name>`
        module. Importing the dict (vs. JSON parsing) is intentional: the
        fixture files contain real SDK Pydantic objects (Message, ChatCompletion)
        that we want to round-trip without re-serialization.

  * `record_response(service: str, key: str, response: Any) -> None`
        Hook used by the boundary layer when both `USE_REAL_APIS=true` and
        `RECORD_MOCK_RESPONSES=true`. Slice 2 ships the in-memory recorder
        and an `_RECORDED` dict that the Eval-agent's writer can drain.
        The actual .py-fixture file emitter is left for the Eval slice — see
        `dump_recorded_to_file()` for the stub.

Implementation note: the recorder writes to an in-process dict keyed by
service name. We do NOT touch disk from inside a mock — tests can assert
on the in-memory state, and the writer is an explicit, opt-in step.
"""

from __future__ import annotations

import importlib
from typing import Any

# Per-service in-memory recorder. Keys are blake2b hex digests from
# `_hashing`; values are whatever the real SDK call returned (Message,
# ChatCompletion, EmbeddingsObject, RerankResponse, …).
_RECORDED: dict[str, dict[str, Any]] = {
    "anthropic": {},
    "hyperbolic": {},
    "voyage": {},
    "cohere": {},
}


def load_fixtures(module_path: str) -> dict[str, Any]:
    """Import a fixture module and return its `RESPONSES` dict.

    `module_path` is dotted, e.g. `agentforge.mocks.fixtures.anthropic_responses`.
    Returns an empty dict if the module exists but defines no `RESPONSES`,
    so a brand-new service can ship without a seed file and still work
    (mock falls through to its default canned response).
    """
    try:
        mod = importlib.import_module(module_path)
    except ModuleNotFoundError:
        return {}
    return dict(getattr(mod, "RESPONSES", {}))


def record_response(service: str, key: str, response: Any) -> None:
    """In-memory recorder. Boundary layer calls this when recording is on.

    Idempotent: re-recording the same key overwrites — last-write-wins
    matches Recording-mode semantics where the most recent live API
    response is the canonical truth.
    """
    if service not in _RECORDED:
        _RECORDED[service] = {}
    _RECORDED[service][key] = response


def get_recorded(service: str) -> dict[str, Any]:
    """Return a copy of the per-service recorded responses (for inspection)."""
    return dict(_RECORDED.get(service, {}))


def clear_recorded(service: str | None = None) -> None:
    """Clear recorded responses. Tests use this between cases."""
    if service is None:
        for k in _RECORDED:
            _RECORDED[k].clear()
    else:
        _RECORDED.get(service, {}).clear()


def dump_recorded_to_file(service: str, output_path: str) -> None:  # pragma: no cover
    """STUB — the Eval Sub-Agent owns the .py-fixture writer.

    Slice 2 contract: in-memory recorder is exercised; serialization to a
    Python module file (with proper SDK-type repr) lands in slice 7's
    eval scaffolding.

    The signature stays stable so the Eval agent can wire its writer to
    this exact entry point without touching the boundary layer.
    """
    # TODO: covered by EvalSubAgent — fixture-file emitter ships in slice 7.
    raise NotImplementedError(
        "dump_recorded_to_file is a slice-7 deliverable; use get_recorded() "
        f"to inspect the in-memory recorder for service={service!r}."
    )

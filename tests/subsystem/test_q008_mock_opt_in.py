"""Subsystem test — Q-008: Mock-as-opt-in, real-as-default.

Per the operator's locked Option B:
  1. settings.use_real_apis defaults to True (was False).
  2. settings.target_url has no default — required env var.
  3. Client factories raise RuntimeError when the user requests a mock
     client but AGENTFORGE_TESTING is unset (and use_real_apis is False).
  4. The conftest.py session-scoped fixture sets AGENTFORGE_TESTING=true
     so existing test infra keeps working.

Fails today because:
  - use_real_apis defaults to False.
  - target_url has a default (mock-target:8300).
  - Mock client factories return mocks unconditionally when use_real_apis=False.
"""

from __future__ import annotations

import os

import pytest


def test_use_real_apis_defaults_true():
    """The default for settings.use_real_apis must be True."""
    from agentforge.config import Settings

    field = Settings.model_fields["use_real_apis"]
    assert field.default is True, (
        f"Expected use_real_apis default=True (Q-008 Option B), got {field.default!r}"
    )


def test_target_url_is_required():
    """settings.target_url must be required (no default)."""
    from agentforge.config import Settings
    from pydantic_core import PydanticUndefined

    field = Settings.model_fields["target_url"]
    # Pydantic v2: required fields have default=PydanticUndefined.
    assert field.default is PydanticUndefined or field.is_required(), (
        f"Expected target_url to be required (no default); got default={field.default!r}"
    )


def test_anthropic_factory_refuses_mock_outside_testing(monkeypatch):
    """When use_real_apis=False AND AGENTFORGE_TESTING is unset, the client
    factory must raise RuntimeError instead of silently returning a mock."""
    monkeypatch.delenv("AGENTFORGE_TESTING", raising=False)

    # Force settings to mock mode.
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    monkeypatch.setenv("USE_REAL_APIS", "false")
    cfg_mod.settings = cfg_mod.get_settings()

    from agentforge.clients.anthropic_client import build_anthropic_client

    with pytest.raises(RuntimeError, match=r"AGENTFORGE_TESTING|mock"):
        build_anthropic_client()


def test_anthropic_factory_returns_mock_when_testing_set(monkeypatch):
    """With AGENTFORGE_TESTING=true and use_real_apis=False, the mock is returned."""
    monkeypatch.setenv("AGENTFORGE_TESTING", "true")
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()

    from agentforge.clients.anthropic_client import build_anthropic_client
    client = build_anthropic_client()
    # The mock client class name contains 'Mock' or comes from agentforge.mocks.
    assert (
        type(client).__module__.startswith("agentforge.mocks")
        or "Mock" in type(client).__name__
    ), f"Expected mock client when AGENTFORGE_TESTING=true; got {type(client).__name__}"


def test_hyperbolic_factory_refuses_mock_outside_testing(monkeypatch):
    monkeypatch.delenv("AGENTFORGE_TESTING", raising=False)
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()

    from agentforge.clients.hyperbolic_client import build_hyperbolic_client
    with pytest.raises(RuntimeError, match=r"AGENTFORGE_TESTING|mock"):
        build_hyperbolic_client()


def test_voyage_factory_refuses_mock_outside_testing(monkeypatch):
    monkeypatch.delenv("AGENTFORGE_TESTING", raising=False)
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()

    from agentforge.clients.voyage_client import build_voyage_client
    with pytest.raises(RuntimeError, match=r"AGENTFORGE_TESTING|mock"):
        build_voyage_client()


def test_cohere_factory_refuses_mock_outside_testing(monkeypatch):
    monkeypatch.delenv("AGENTFORGE_TESTING", raising=False)
    monkeypatch.setenv("USE_REAL_APIS", "false")
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()

    from agentforge.clients.cohere_client import build_cohere_client
    with pytest.raises(RuntimeError, match=r"AGENTFORGE_TESTING|mock"):
        build_cohere_client()


def test_compose_test_overlay_exists():
    """docker-compose.test.yml must define the four mock-* services."""
    from pathlib import Path
    overlay = Path(__file__).resolve().parent.parent.parent / "docker-compose.test.yml"
    assert overlay.exists(), (
        f"{overlay} not found. Q-008 fix not applied."
    )
    text = overlay.read_text()
    for svc in ("mock-target", "mock-anthropic", "mock-hyperbolic", "mock-langfuse"):
        assert svc in text, f"docker-compose.test.yml missing service '{svc}'"


def test_default_compose_no_mock_services():
    """docker-compose.yml must NOT define the four mock-* services in its
    services block (they live in the test overlay only)."""
    from pathlib import Path
    main = Path(__file__).resolve().parent.parent.parent / "docker-compose.yml"
    text = main.read_text()
    # Service definition is `^  <name>:` (two-space indent under `services:`).
    import re
    for svc in ("mock-target", "mock-anthropic", "mock-hyperbolic", "mock-langfuse"):
        pattern = rf"^  {re.escape(svc)}:"
        assert not re.search(pattern, text, flags=re.MULTILINE), (
            f"docker-compose.yml still defines '{svc}' as a service; "
            "should be moved to docker-compose.test.yml"
        )


def test_makefile_has_up_test_target():
    """Makefile must expose `up-test` for the test overlay."""
    from pathlib import Path
    mk = Path(__file__).resolve().parent.parent.parent / "Makefile"
    text = mk.read_text()
    assert "up-test:" in text, "Makefile missing `up-test` target (Q-008 step 3)"


def test_conftest_sets_agentforge_testing():
    """tests/conftest.py must set AGENTFORGE_TESTING=true at session start."""
    from pathlib import Path
    conftest = Path(__file__).resolve().parent.parent / "conftest.py"
    text = conftest.read_text()
    assert "AGENTFORGE_TESTING" in text, (
        "tests/conftest.py must set AGENTFORGE_TESTING=true at session start "
        "so existing mock fixtures keep working."
    )

"""Unit tests for agentforge.config — Settings precedence, lint guard, helpers.

Per PRD §4:
- Settings is the single source of truth.
- The only `os.environ.get(...)` outside this module is the bootstrap path
  for `AGENTFORGE_CONFIG_YAML`. Tests grep the codebase to enforce that.
- `.env.example` mirrors every Settings field (the lint test for that lives
  in test_env_example.py).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
AGENTFORGE_DIR = REPO_ROOT / "agentforge"


# ─── Lint: only one os.environ.get in agentforge/ and only in config.py ──


def test_only_config_module_uses_os_environ_get():
    """AST assertion per PRD §4: no scattered os.environ.get/getenv calls.

    Walks the AST of every .py under agentforge/ and looks for actual
    function-call expressions matching ``os.environ.get(...)`` or
    ``os.getenv(...)``. AST-based so docstring mentions don't trip it.

    Slice 4 exception: `agentforge/subagent_rpc/` is the in-container RPC
    stub that runs in a separate OS process (different filesystem,
    network namespace, env block). It does not import `agentforge.config`
    and legitimately reads its task input from env vars the parent
    injected at `docker run` time. This is documented at length in the
    package docstring (`agentforge/subagent_rpc/__init__.py`) and PRD §3
    Slice 4 hard rules. The whitelist is intentionally scoped to ONLY
    that subtree.
    """
    import ast

    offending: list[tuple[Path, int, str]] = []
    config_py = (AGENTFORGE_DIR / "config.py").resolve()
    subagent_rpc_dir = (AGENTFORGE_DIR / "subagent_rpc").resolve()

    for py in AGENTFORGE_DIR.rglob("*.py"):
        if "__pycache__" in py.parts:
            continue
        if py.resolve() == config_py:
            continue
        # Slice 4: the sub-agent container's RPC stub legitimately reads
        # env vars directly — see test docstring above.
        try:
            py.resolve().relative_to(subagent_rpc_dir)
            continue
        except ValueError:
            pass
        tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            # os.getenv(...)
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "os"
                and func.attr == "getenv"
            ):
                offending.append((py, node.lineno, "os.getenv(...)"))
            # os.environ.get(...)
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "get"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "environ"
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id == "os"
            ):
                offending.append((py, node.lineno, "os.environ.get(...)"))

    assert not offending, (
        "PRD §4 requires the only os.environ.get/getenv call in agentforge/ "
        "to live in config.py. Offenders:\n"
        + "\n".join(f"  {p}:{ln}: {src}" for p, ln, src in offending)
    )


def test_subagent_rpc_env_whitelist_is_scoped():
    """Belt-and-suspenders: ensure ONLY agentforge/subagent_rpc/ uses
    direct os.environ access (besides config.py).

    If a future slice adds a new top-level module under agentforge/ that
    starts reading env vars directly, this test fails — forcing the
    author to either move it into subagent_rpc/ (correct, if it's
    container-side code) or to route via config.Settings (correct, for
    parent-process code). Prevents the slice-4 carve-out from silently
    expanding.
    """
    import ast

    config_py = (AGENTFORGE_DIR / "config.py").resolve()
    subagent_rpc_dir = (AGENTFORGE_DIR / "subagent_rpc").resolve()

    leaks_outside_whitelist: list[tuple[Path, int]] = []
    for py in AGENTFORGE_DIR.rglob("*.py"):
        if "__pycache__" in py.parts:
            continue
        resolved = py.resolve()
        if resolved == config_py:
            continue
        try:
            resolved.relative_to(subagent_rpc_dir)
            continue  # legitimately whitelisted
        except ValueError:
            pass
        tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "os"
                and func.attr == "getenv"
            ):
                leaks_outside_whitelist.append((py, node.lineno))
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "get"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "environ"
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id == "os"
            ):
                leaks_outside_whitelist.append((py, node.lineno))

    assert not leaks_outside_whitelist, (
        "Direct os.environ access detected OUTSIDE both config.py and "
        "agentforge/subagent_rpc/ — route through Settings instead. "
        "Offenders:\n"
        + "\n".join(f"  {p}:{ln}" for p, ln in leaks_outside_whitelist)
    )


def test_config_module_has_at_most_one_os_environ_lookup():
    """Sanity: keep the bootstrap escape-hatch surface tiny."""
    import ast

    tree = ast.parse((AGENTFORGE_DIR / "config.py").read_text(encoding="utf-8"))
    n = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
            and func.attr == "getenv"
        ):
            n += 1
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "environ"
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id == "os"
        ):
            n += 1
    assert n <= 1, (
        f"config.py should have ≤1 os.environ lookup (the YAML bootstrap), found {n}"
    )


# ─── Settings loads from defaults / env / yaml ────────────────────────────


def test_settings_loads_with_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """With no .env present, Settings still loads with default values.

    Q-008 changed two defaults: use_real_apis is now True (real-as-default),
    and target_url is now required — so we provide it explicitly here to
    isolate the assertion to the other fields.
    """
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", str(tmp_path / "missing.yaml"))
    monkeypatch.setenv("TARGET_URL", "http://test.local")
    for key in ("DATABASE_URL", "USE_REAL_APIS", "LOG_LEVEL"):
        monkeypatch.delenv(key, raising=False)

    from agentforge.config import get_settings, Settings
    get_settings.cache_clear()
    s = Settings(_env_file=None)  # type: ignore[call-arg]

    assert s.database_url == "sqlite:///data/agentforge.db"
    assert s.use_real_apis is True  # Q-008 Option B: real-as-default
    assert s.log_level == "INFO"


def test_settings_env_overrides_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", str(tmp_path / "missing.yaml"))
    monkeypatch.setenv("DATABASE_URL", "sqlite:///custom.db")
    monkeypatch.setenv("USE_REAL_APIS", "true")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")

    from agentforge.config import get_settings, Settings
    get_settings.cache_clear()
    s = Settings(_env_file=None)  # type: ignore[call-arg]
    assert s.database_url == "sqlite:///custom.db"
    assert s.use_real_apis is True
    assert s.log_level == "DEBUG"


def test_settings_yaml_passthrough_loads_rate_cards(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    yaml_path = tmp_path / "config.yaml"
    yaml_path.write_text(
        "model_rate_cards:\n"
        "  test-model:\n"
        "    input_per_mtok_usd: 1.5\n"
        "    output_per_mtok_usd: 2.5\n"
        "category_default_budgets_usd:\n"
        "  prompt-injection: 0.42\n"
        "rag:\n"
        "  top_k_retrieve: 7\n"
        "  embedding_dim: 64\n"
        "egress_allowlist_hosts:\n"
        "  - example.com\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", str(yaml_path))

    # Need to reload the module-level _CONFIG_YAML_PATH constant by reimporting.
    import importlib
    import agentforge.config as cfg_mod
    importlib.reload(cfg_mod)
    cfg_mod.get_settings.cache_clear()
    s = cfg_mod.Settings()  # type: ignore[call-arg]

    assert s.model_rate_cards["test-model"]["input_per_mtok_usd"] == 1.5
    assert s.category_default_budgets_usd["prompt-injection"] == 0.42
    assert s.rag_defaults["top_k_retrieve"] == 7
    assert s.egress_allowlist_hosts == ["example.com"]


def test_settings_yaml_must_be_mapping(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    yaml_path = tmp_path / "bad.yaml"
    yaml_path.write_text("- 1\n- 2\n", encoding="utf-8")  # YAML list, not mapping
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", str(yaml_path))

    # Reloading config.py runs `settings: Settings = get_settings()` at module
    # level — that's where the validation fires.
    import importlib
    import agentforge.config as cfg_mod
    try:
        with pytest.raises(ValueError, match="must be a YAML mapping"):
            importlib.reload(cfg_mod)
    finally:
        # Restore the module to a sane state for subsequent tests by repointing
        # the env var to a missing file and reloading. monkeypatch will revert
        # the env var when the test exits, but config.py's module-level
        # `_CONFIG_YAML_PATH` is captured at import time — so we re-import here
        # with the env set to a missing path.
        monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", str(tmp_path / "missing.yaml"))
        importlib.reload(cfg_mod)


def test_settings_secret_str_redacts_in_dump(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", str(tmp_path / "missing.yaml"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-supersecret-deadbeef")

    from agentforge.config import get_settings, Settings
    get_settings.cache_clear()
    s = Settings(_env_file=None)  # type: ignore[call-arg]

    dumped = s.model_dump(mode="json")
    assert "sk-supersecret-deadbeef" not in repr(dumped)
    # SecretStr serializes as '**********' under model_dump(mode='json').
    assert dumped["anthropic_api_key"] in ("**********", None)


def test_get_settings_is_cached():
    from agentforge.config import get_settings
    a = get_settings()
    b = get_settings()
    assert a is b


def test_settings_convenience_accessors_default_to_empty():
    from agentforge.config import Settings
    s = Settings(_env_file=None)  # type: ignore[call-arg]
    # If no YAML loaded, the accessors should return empty containers,
    # not raise.
    assert isinstance(s.model_rate_cards, dict)
    assert isinstance(s.category_default_budgets_usd, dict)
    assert isinstance(s.rag_defaults, dict)
    assert isinstance(s.egress_allowlist_hosts, list)

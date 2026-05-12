"""AST scan: real provider SDKs may only be imported under
`agentforge/clients/` and (for type/return-shape parity) `agentforge/mocks/`.

Acceptance (PRD §3 Slice 2 implicit): "no module outside `agentforge/clients/`
(and mocks themselves) imports a real SDK client."

We walk every .py under `agentforge/`, parse its AST, and assert no
top-level `import anthropic`, `import openai`, `import voyageai`,
`import cohere`, `import langfuse`, `from langfuse import ...` etc.
appears outside the allowed roots.

Note: the mocks DO import provider types (e.g. `from anthropic.types import
Message`) so they can return real Pydantic objects per the design rationale
in mock_anthropic.py. Those are allowed.
"""

from __future__ import annotations

import ast
from pathlib import Path

PROVIDER_PACKAGES = {"anthropic", "openai", "voyageai", "cohere", "langfuse"}

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
AGENTFORGE_DIR = REPO_ROOT / "agentforge"

# Allowed roots — any .py whose path starts with one of these may import
# any provider SDK. Everything else must NOT.
ALLOWED_PREFIXES = (
    AGENTFORGE_DIR / "clients",
    AGENTFORGE_DIR / "mocks",
)


def _iter_python_files() -> list[Path]:
    return [p for p in AGENTFORGE_DIR.rglob("*.py") if p.is_file()]


def _is_allowed(path: Path) -> bool:
    rp = path.resolve()
    return any(str(rp).startswith(str(prefix.resolve())) for prefix in ALLOWED_PREFIXES)


def _provider_imports_in(path: Path) -> list[tuple[int, str]]:
    """Return [(lineno, dotted_name), ...] for any provider SDK import."""
    text = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError:
        return []
    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in PROVIDER_PACKAGES:
                    hits.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in PROVIDER_PACKAGES:
                names = ", ".join(a.name for a in node.names)
                hits.append((node.lineno, f"from {node.module} import {names}"))
    return hits


def test_no_provider_sdk_imports_outside_clients_or_mocks():
    """Scan agentforge/ — every .py outside clients/ and mocks/ must be
    SDK-import-free."""
    violations: dict[str, list[tuple[int, str]]] = {}
    for path in _iter_python_files():
        if _is_allowed(path):
            continue
        hits = _provider_imports_in(path)
        if hits:
            violations[str(path.relative_to(REPO_ROOT))] = hits
    assert not violations, (
        "Provider SDK imports are forbidden outside agentforge/clients/ "
        "and agentforge/mocks/. Violations:\n"
        + "\n".join(
            f"  {p}: " + ", ".join(f"L{ln}:{name}" for ln, name in hits)
            for p, hits in violations.items()
        )
    )


def test_clients_directory_is_allowed_and_does_import_at_least_one_provider():
    """Sanity: the clients/ directory IS allowed to import provider SDKs.
    (If this fails, the boundary is mis-placed — scan would be vacuous.)"""
    found_any = False
    for path in (AGENTFORGE_DIR / "clients").rglob("*.py"):
        if _provider_imports_in(path):
            found_any = True
            break
    assert found_any, (
        "Expected at least one provider SDK import under agentforge/clients/ — "
        "if there are none, the AST scan above is vacuous."
    )


def test_mocks_directory_imports_provider_types():
    """Mocks intentionally import provider Pydantic types (Message, etc.).
    This sanity-checks that the allowance is being used as designed."""
    found_any = False
    for path in (AGENTFORGE_DIR / "mocks").rglob("*.py"):
        if _provider_imports_in(path):
            found_any = True
            break
    assert found_any, (
        "Expected at least one provider type import under agentforge/mocks/ "
        "(mocks return real SDK Pydantic objects per design)."
    )

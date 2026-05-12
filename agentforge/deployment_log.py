"""Deployment-log writer (PRD §3 Slice 9, PRD §8).

Append-only writer for `.deployment-log.md` at the repo root. The file
is gitignored; each operator's machine has its own history. Entries
follow the schema documented in the file's header.

Public API:

    append_entry(action, environment, operator, outcome, refs, detail=None)
        Append a new `### YYYY-MM-DD HH:MM TZ — <action title>` block.

Used by:

    - The Docker entrypoint script (`up` / `migrate` events).
    - The CLI when it does anything that changes deployed state.
    - Operators directly (rare — usually they edit by hand).

Design notes:

  - Repo root is discovered by walking up from this module until a
    `.git` directory is found. Docker entrypoints typically pass
    `log_path=` explicitly because the container's view of the repo
    is `/agentforge`, not `/agentforge/.git`.
  - The writer is intentionally synchronous + best-effort: failure to
    write the log NEVER blocks the calling operation. We log to stderr
    and continue.
  - No locking. Operators run one shell at a time on a machine; a
    rare race produces interleaved entries that are still readable.
  - We do NOT validate `action` against an enum at write time — the
    schema in the file's header lists the canonical set, but operators
    sometimes need a one-off action label and we'd rather have an
    unusual entry than a missing one.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

# The file's expected location (gitignored). Resolved lazily so tests
# can pass `log_path=` to redirect.
_DEFAULT_LOG_FILENAME = ".deployment-log.md"


def _find_repo_root(start: Path | None = None) -> Path:
    """Walk up from `start` looking for a `.git` dir.

    Falls back to the module's grand-parent (where `agentforge/` lives)
    if nothing is found — this mirrors `agentforge.config` and works
    inside the platform container where there's no `.git`.
    """
    here = (start or Path(__file__)).resolve()
    if here.is_file():
        here = here.parent
    for parent in (here, *here.parents):
        if (parent / ".git").exists():
            return parent
    # Fallback: the directory containing the `agentforge/` package.
    return Path(__file__).resolve().parent.parent


def _utc_now_str() -> str:
    """`YYYY-MM-DD HH:MM UTC` — matches the file's header schema."""
    now = datetime.now(tz=timezone.utc)
    return now.strftime("%Y-%m-%d %H:%M UTC")


def _format_refs(refs: Iterable[str] | str | None) -> str:
    """Render the Refs line. Accepts a list or a single string."""
    if refs is None:
        return "_(none)_"
    if isinstance(refs, str):
        return f"`{refs}`" if refs else "_(none)_"
    items = [r for r in refs if r]
    if not items:
        return "_(none)_"
    return ", ".join(f"`{r}`" for r in items)


def append_entry(
    *,
    action: str,
    environment: str,
    operator: str,
    outcome: str,
    refs: Iterable[str] | str | None = None,
    detail: str | None = None,
    log_path: Path | str | None = None,
) -> Path:
    """Append a new entry to `.deployment-log.md`.

    Returns the path written to. Best-effort — never raises; on failure,
    writes a notice to stderr and returns the intended path so callers
    can still log the attempt elsewhere if they want to.

    Schema (matches the file header):

        ### YYYY-MM-DD HH:MM UTC — <action>

        - **Action:** <action>
        - **Environment:** <environment>
        - **Operator:** <operator>
        - **Outcome:** <outcome>
        - **Refs:** <refs>

        <optional detail paragraph>
    """
    if log_path is None:
        log_path = _find_repo_root() / _DEFAULT_LOG_FILENAME
    log_path = Path(log_path)

    header = f"### {_utc_now_str()} — {action}"
    body_lines = [
        "",
        header,
        "",
        f"- **Action:** {action}",
        f"- **Environment:** {environment}",
        f"- **Operator:** {operator}",
        f"- **Outcome:** {outcome}",
        f"- **Refs:** {_format_refs(refs)}",
    ]
    if detail:
        body_lines.append("")
        body_lines.append(detail.strip())
    body_lines.append("")  # trailing newline so the next entry is separated
    block = "\n".join(body_lines) + "\n"

    try:
        # Create the file with a placeholder header if it doesn't exist
        # — this happens on a fresh clone before the operator has done
        # anything. The header documents the schema for future entries.
        if not log_path.exists():
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(_INITIAL_HEADER, encoding="utf-8")
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(block)
    except OSError as exc:  # pragma: no cover — covered by EvalSubAgent
        # Never raise — log writes must not break the calling operation.
        print(
            f"[deployment_log] WARN: could not append to {log_path}: {exc}",
            file=sys.stderr,
        )

    return log_path


_INITIAL_HEADER = """# Deployment Log — AgentForge Adversarial AI Security Platform

> **Local-only.** Gitignored per PRD §8. Append-only operational history.
> Each entry: timestamp, action, environment, operator, outcome. Optional
> detail block under each entry.
>
> Do NOT include secrets, tokens, or PHI in this file. Refer to credentials
> by name (e.g. "rotated HYPERBOLIC_API_KEY") never by value.

---

## Schema (per entry)

```markdown
### YYYY-MM-DD HH:MM TZ — <action title>

- **Action:** <init | build | up | down | restart | migrate | rotate-secret | deploy-target | upgrade | rollback>
- **Environment:** <local-dev | staging | prod | other>
- **Operator:** <handle / email>
- **Outcome:** <success | failed | partial>
- **Refs:** <commit sha / PR / ticket>

<optional detail paragraph — what was attempted, what happened, what to do next>
```

---

## Entries
"""

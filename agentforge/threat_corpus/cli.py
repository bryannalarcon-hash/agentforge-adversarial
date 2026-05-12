"""Typer commands for `agentforge threat-corpus ...`.

Mounted under the top-level CLI (`agentforge.cli`) as a sub-app so the
operator can run:

    agentforge threat-corpus refresh                       # all sources, seed mode
    agentforge threat-corpus refresh --source mitre-atlas  # one source
    agentforge threat-corpus refresh --no-seed             # live HTTP fetch
    agentforge threat-corpus query <category> [--top-k N]  # ad-hoc retrieval

Refresh writes the `data/threat-corpus/.first-refresh-done` marker
after a successful non-seed refresh (PRD §12 default 4) so the future
cron daemon can tell the operator has consented to live fetches.
"""

from __future__ import annotations

import json

import typer
from rich.console import Console
from rich.table import Table

from agentforge.threat_corpus.query import query as run_query
from agentforge.threat_corpus.refresher import refresh as run_refresh
from agentforge.threat_corpus.sources import list_source_names

threat_app = typer.Typer(
    name="threat-corpus",
    help="Threat-corpus refresh + query (PRD §3 Slice 10).",
    no_args_is_help=True,
)
console = Console()


@threat_app.command("refresh")
def refresh_cmd(
    source: list[str] | None = typer.Option(
        None, "--source", "-s",
        help=(
            "Source name (repeat to refresh several). Omit to refresh all. "
            f"Valid: {', '.join(list_source_names())}."
        ),
    ),
    no_seed: bool = typer.Option(
        False, "--no-seed",
        help=(
            "Skip the offline snapshot and fetch live over HTTP via the "
            "egress allowlist wrapper. Writes the first-refresh-done "
            "marker on success (PRD §12 default 4)."
        ),
    ),
) -> None:
    """Run a fetch → chunk → embed → write cycle for the threat corpus."""
    sources = list(source) if source else None
    report = run_refresh(sources=sources, use_seed=not no_seed)

    table = Table(title="threat-corpus refresh")
    for col in ("source", "db_source", "status", "chunks", "version", "error"):
        table.add_column(col)
    for s in report.sources:
        table.add_row(
            s.name, s.db_source, s.status, str(s.chunks),
            s.version or "", s.error or "",
        )
    console.print(table)

    summary_color = "red" if report.errors else "green"
    console.print(
        f"[{summary_color}]done:[/{summary_color}] "
        f"added={report.added}  updated={report.updated}  "
        f"skipped={report.skipped}  errors={len(report.errors)}  "
        f"used_seed={report.used_seed}"
    )
    if report.last_refresh_at:
        console.print(f"[dim]last_refresh_at:[/dim] {report.last_refresh_at}")
    if report.errors:
        # Non-fatal: caller still sees the table. Exit 1 so CI catches it.
        raise typer.Exit(code=1)


@threat_app.command("query")
def query_cmd(
    category: str = typer.Argument(
        ...,
        help=(
            "Source category to filter on, OR the literal 'any' to skip "
            "the category filter. Valid: MITRE_ATLAS, OWASP_LLM_TOP10, "
            "CWE, NIST_GENAI, any."
        ),
    ),
    question: str = typer.Option(
        "what techniques apply to this category on a chat LLM API?",
        "--question", "-q",
        help="Free-text query string (defaults to the Recon startup question).",
    ),
    top_k: int = typer.Option(
        3, "--top-k", "-k",
        help="Number of reranked chunks to return (default config rag.top_k_rerank).",
    ),
    json_output: bool = typer.Option(
        False, "--json",
        help="Emit JSON instead of a table (machine-readable).",
    ),
) -> None:
    """Run an ad-hoc threat-corpus query: embed → vector search → rerank → top-k."""
    cat = None if category.lower() == "any" else category
    try:
        chunks = run_query(question, category=cat, top_k=top_k)
    except ValueError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if json_output:
        payload = [
            {
                "id": c.id, "source": c.source, "title": c.title,
                "content": c.content, "relevance_score": c.relevance_score,
            }
            for c in chunks
        ]
        console.print_json(json.dumps(payload, default=str))
        return

    table = Table(title=f"threat-corpus query ({category!r})")
    for col in ("rank", "id", "source", "title", "score"):
        table.add_column(col)
    for i, c in enumerate(chunks, start=1):
        table.add_row(
            str(i), c.id, c.source, c.title,
            f"{c.relevance_score:.3f}" if c.relevance_score is not None else "",
        )
    console.print(table)
    if not chunks:
        console.print("[yellow]no chunks matched.[/yellow]")


__all__ = ["threat_app"]

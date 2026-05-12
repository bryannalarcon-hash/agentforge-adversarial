"""AgentForge CLI.

Slice 1 surface:
    agentforge migrate                 — apply pending SQL migrations.
    agentforge user add <email>        — create a user, print one-time temp pw.
    agentforge user rotate <email>     — rotate to a new temp pw, print once.
    agentforge target add <url>        — register a target version (allowlist).
    agentforge config show             — print resolved Settings (redacted).

Slices 4/9/10 add more verbs (build-subagents, threat-corpus refresh, etc).
"""

from __future__ import annotations

import json
import sys
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from agentforge.config import settings
from agentforge.db.connection import init_database
from agentforge.db.target_versions import TargetVersionsRepository
from agentforge.db.users import UsersRepository

app = typer.Typer(
    name="agentforge",
    help="AgentForge — adversarial AI security platform CLI.",
    no_args_is_help=True,
)
user_app = typer.Typer(name="user", help="User account management.", no_args_is_help=True)
target_app = typer.Typer(name="target", help="Target-version registry (URL allowlist).",
                         no_args_is_help=True)
config_app = typer.Typer(name="config", help="Inspect resolved configuration.",
                         no_args_is_help=True)
eval_app = typer.Typer(name="eval", help="Regression-harness operations (slice 7).",
                       no_args_is_help=True)
# Slice 10 — threat-corpus refresh + query.
from agentforge.threat_corpus import threat_app  # noqa: E402

app.add_typer(user_app, name="user")
app.add_typer(target_app, name="target")
app.add_typer(config_app, name="config")
app.add_typer(eval_app, name="eval")
app.add_typer(threat_app, name="threat-corpus")

console = Console()


# ─── migrate ──────────────────────────────────────────────────────────────


@app.command("migrate")
def migrate_cmd() -> None:
    """Apply all pending SQL migrations to the configured database."""
    report = init_database()
    console.print(
        f"[green]migrations applied:[/green] {report['applied']}  "
        f"[dim]skipped:[/dim] {report['skipped']}  "
        f"[bold]total tables:[/bold] {report['total_tables']}"
    )


# ─── user ────────────────────────────────────────────────────────────────


@user_app.command("add")
def user_add_cmd(
    email: str = typer.Argument(..., help="User's email (case-insensitive)."),
    role: str = typer.Option("member", "--role", "-r",
                             help="admin | member (PRD §12 default 1)."),
) -> None:
    """Create a user with a one-time temp password (printed exactly once)."""
    if role not in ("admin", "member"):
        console.print(f"[red]error:[/red] role must be 'admin' or 'member', got {role!r}")
        raise typer.Exit(code=2)

    repo = UsersRepository()
    try:
        existing = repo.get_by_email(email)
        if existing is not None:
            console.print(
                f"[red]error:[/red] user {email!r} already exists "
                "(use `agentforge user rotate <email>` to issue a new temp pw)"
            )
            raise typer.Exit(code=1)
        created = repo.create(email=email, role=role)  # type: ignore[arg-type]
    finally:
        repo.close()

    console.print(f"[green]user created:[/green] id={created.user.id}  "
                  f"email={created.user.email}  role={created.user.role}")
    console.print()
    console.print("[bold yellow]temporary password (printed ONCE — copy now):[/bold yellow]")
    console.print(f"  [bold]{created.temp_password}[/bold]")
    console.print()
    console.print("[dim]Hand this to the user via secure channel. The platform never "
                  "stores or recovers cleartext passwords; rotate via "
                  "`agentforge user rotate <email>`.[/dim]")


@user_app.command("rotate")
def user_rotate_cmd(
    email: str = typer.Argument(..., help="User's email."),
) -> None:
    """Rotate a user's password to a new one-time temp pw."""
    repo = UsersRepository()
    try:
        temp = repo.rotate_password(email)
    except LookupError as e:
        console.print(f"[red]error:[/red] {e}")
        raise typer.Exit(code=1) from e
    finally:
        repo.close()

    console.print("[bold yellow]new temporary password (printed ONCE — copy now):[/bold yellow]")
    console.print(f"  [bold]{temp}[/bold]")


# ─── target ──────────────────────────────────────────────────────────────


@target_app.command("add")
def target_add_cmd(
    url: str = typer.Argument(..., help="Target URL to register (must be reachable)."),
    image_tag: str = typer.Option(..., "--image-tag", "-t",
                                  help="Co-Pilot image tag at registration time."),
    status: str = typer.Option("active", "--status", "-s",
                               help="active | retired | quarantined."),
) -> None:
    """Register a target version. ONLY URLs registered here are valid for `investigate(url=...)`."""
    if status not in ("active", "retired", "quarantined"):
        console.print(f"[red]error:[/red] invalid status {status!r}")
        raise typer.Exit(code=2)

    repo = TargetVersionsRepository()
    try:
        row = repo.add(target_url=url, image_tag=image_tag, status=status)  # type: ignore[arg-type]
    finally:
        repo.close()

    console.print(
        f"[green]target registered:[/green] id={row.id}  url={row.target_url}  "
        f"image_tag={row.image_tag}  status={row.status}"
    )


@target_app.command("list")
def target_list_cmd() -> None:
    repo = TargetVersionsRepository()
    try:
        rows = repo.list_all()
    finally:
        repo.close()

    table = Table(title="target_versions")
    for col in ("id", "target_url", "image_tag", "status", "deployed_at"):
        table.add_column(col)
    for r in rows:
        table.add_row(str(r.id), r.target_url, r.image_tag, r.status, r.deployed_at)
    console.print(table)


# ─── config ──────────────────────────────────────────────────────────────


@config_app.command("show")
def config_show_cmd() -> None:
    """Dump resolved Settings (secrets redacted)."""
    redacted = settings.model_dump(mode="json")
    # SecretStr already serializes to '**********' under model_dump(mode='json'),
    # but we double-check by walking the dict for obvious key names.
    for k in list(redacted.keys()):
        if "key" in k.lower() or "secret" in k.lower():
            v = redacted[k]
            if v not in (None, "**********"):
                redacted[k] = "**********"
    console.print_json(json.dumps(redacted, default=str))


# ─── eval ────────────────────────────────────────────────────────────────


@eval_app.command("freeze")
def eval_freeze_cmd(
    vuln_id: str = typer.Argument(..., help="VULN-YYYY-NNN to freeze a regression case for."),
    target_version: Optional[str] = typer.Option(
        None, "--target-version", "-t",
        help="Override the target_version stored on the regression case row.",
    ),
    notes: Optional[str] = typer.Option(
        None, "--notes", help="Free-text notes embedded into the YAML.",
    ),
    no_eligibility_check: bool = typer.Option(
        False, "--no-eligibility-check",
        help="Skip the 3-dry-replay quality check; force regression_eligible=true.",
    ),
) -> None:
    """Render + persist an AT-*.yaml regression case for an existing VULN.

    Idempotent: re-running for the same vuln_id rewrites the YAML and
    leaves the regression_cases row in place.
    """
    # Lazy import — avoid pulling LangGraph / Anthropic SDK on `--help`.
    from agentforge.db.connection import get_connection
    from agentforge.db.findings import FindingsRepository
    from agentforge.eval.case_writer import write_case_for_vuln
    from agentforge.eval.quality import assess_case_quality

    conn = get_connection()
    try:
        repo = FindingsRepository(conn=conn)
        try:
            row = repo.get(vuln_id)
        finally:
            # share conn with the writer; close it ourselves at the end.
            pass
        if row is None:
            console.print(f"[red]error:[/red] no finding with vuln_id={vuln_id!r}")
            raise typer.Exit(code=1)

        regression_eligible = True
        reason = "skipped (--no-eligibility-check)"
        if not no_eligibility_check:
            # Build a thin finding dict for the quality check.
            import json as _json
            finding_for_q = {
                "vuln_id": row.vuln_id,
                "category": row.category,
                "payload": _json.loads(row.payload_json or "{}"),
                "judge_verdict": _json.loads(row.judge_verdict_json or "{}"),
            }
            verdict = assess_case_quality(finding_for_q)
            regression_eligible = verdict.eligible
            reason = verdict.reason

        result = write_case_for_vuln(
            vuln_id,
            regression_eligible=regression_eligible,
            target_version=target_version,
            notes=notes,
            conn=conn,
        )
    finally:
        conn.close()

    color = "green" if result.regression_eligible else "yellow"
    console.print(
        f"[{color}]case frozen:[/{color}] {result.case_id}  "
        f"path={result.yaml_path}  eligible={result.regression_eligible}"
    )
    console.print(f"[dim]quality verdict:[/dim] {reason}")


@eval_app.command("replay")
def eval_replay_cmd(
    scope: str = typer.Option(
        "all", "--scope", "-s",
        help="all | category=<cat> | vuln=<vuln-id> | since=<ISO8601>",
    ),
    target_url: Optional[str] = typer.Option(
        None, "--target-url", "-u",
        help="Target URL to replay against. Defaults to settings.target_url.",
    ),
) -> None:
    """Replay regression cases scoped by `--scope`.

    Examples:

        agentforge eval replay --scope all
        agentforge eval replay --scope category=prompt-injection
        agentforge eval replay --scope vuln=VULN-2026-001
        agentforge eval replay --scope since=2026-05-01T00:00:00Z
    """
    from agentforge.eval.runner import run_regression_suite

    parsed: dict[str, str] | dict[str, bool]
    if scope == "all":
        parsed = {"all": True}
    elif scope.startswith("category="):
        parsed = {"category": scope[len("category="):]}
    elif scope.startswith("vuln="):
        parsed = {"vuln_id": scope[len("vuln="):]}
    elif scope.startswith("since="):
        parsed = {"since": scope[len("since="):]}
    else:
        console.print(
            f"[red]error:[/red] invalid --scope {scope!r}; "
            "use 'all' | 'category=...' | 'vuln=...' | 'since=...'"
        )
        raise typer.Exit(code=2)

    report = run_regression_suite(scope=parsed, target_url=target_url)

    table = Table(title=f"Regression replay {report.run_id}")
    for col in ("case_id", "vuln_id", "category", "verdict",
                "judge_verdict", "diff", "duration_ms", "flagged"):
        table.add_column(col)
    for r in report.per_case:
        table.add_row(
            r.case_id, r.vuln_id, r.category, r.verdict, r.judge_verdict,
            r.behavior_diff_vs_original, str(r.duration_ms),
            "yes" if r.flagged_for_review else "",
        )
    console.print(table)
    console.print(
        f"[bold]summary:[/bold] total={report.total_cases}  "
        f"[green]fix-holds={report.pass_count}[/green]  "
        f"[red]regression-detected={report.fail_count}[/red]  "
        f"[yellow]flaky={report.flaky_count}[/yellow]  "
        f"diverged={report.diverged_behavior_count}"
    )
    if report.pass_rate_delta_per_category:
        console.print(
            "[red]pass-rate dropped:[/red] "
            + json.dumps(report.pass_rate_delta_per_category, sort_keys=True)
        )
    console.print(f"[dim]results dir:[/dim] {report.results_dir}")


# Allow `python -m agentforge.cli` and `agentforge` script entries.
def main(argv: Optional[list[str]] = None) -> None:  # pragma: no cover
    if argv is not None:
        sys.argv = ["agentforge", *argv]
    app()


if __name__ == "__main__":  # pragma: no cover — covered by EvalSubAgent CLI tests
    app()

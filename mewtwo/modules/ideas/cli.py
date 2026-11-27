"""mewtwo ideas — the hypothesis board."""

from __future__ import annotations

import click
from rich.table import Table

from ... import config
from ...db import get_db
from ...utils.console import console, error, info, success, warn
from . import board


def _db_and_target():
    db = get_db(config.db_path())
    targets = list(db["targets"].rows)
    if not targets:
        raise click.ClickException("No target in workspace. Run: mewtwo init <name>")
    return db, targets[0]["id"]


@click.group("ideas", invoke_without_command=True)
@click.option("--status", type=click.Choice(board.STATUSES), default=None)
@click.pass_context
def ideas_group(ctx, status):
    """Hypotheses to test, per endpoint. `mewtwo ideas` lists them."""
    if ctx.invoked_subcommand:
        return
    db, tid = _db_and_target()
    rows = board.listing(db, tid, status)
    if not rows:
        info("No ideas yet. Add one: mewtwo ideas add 'can bob read alice's invoices?' --endpoint 'GET /api/invoices/{id}'")
        info("Or ask the analyst: mewtwo ideas suggest")
        return
    t = Table("ID", "Pri", "Status", "Endpoint", "Hypothesis", "From")
    for r in rows:
        t.add_row(r["id"][:8], r["priority"], r["status"], r["endpoint"][:40], r["hypothesis"][:70], r["source"])
    console.print(t)


@ideas_group.command("add")
@click.argument("hypothesis")
@click.option("--endpoint", "-e", default="")
@click.option("--priority", type=click.Choice(board.PRIORITIES), default="medium")
def ideas_add(hypothesis, endpoint, priority):
    db, tid = _db_and_target()
    iid = board.add(db, tid, hypothesis, endpoint, priority=priority)
    success(f"Idea {iid[:8]} added.")


@ideas_group.command("set")
@click.argument("idea_id")
@click.option("--status", type=click.Choice(board.STATUSES), default=None)
@click.option("--note", default=None, help="What you tried / what happened.")
def ideas_set(idea_id, status, note):
    """Update an idea's status and/or append a note."""
    db, tid = _db_and_target()
    try:
        row = board.update(db, tid, idea_id, status, note)
    except (LookupError, ValueError) as e:
        raise click.ClickException(str(e))
    success(f"Idea {row['id'][:8]} → {row['status']}")


@ideas_group.command("show")
@click.argument("idea_id")
def ideas_show(idea_id):
    db, tid = _db_and_target()
    try:
        r = board.find(db, tid, idea_id)
    except LookupError as e:
        raise click.ClickException(str(e))
    console.print(f"[bold]{r['hypothesis']}[/bold]\n{r['endpoint']} · {r['priority']} · {r['status']} · from {r['source']}")
    if r["rationale"]:
        console.print(f"\n[dim]Why:[/dim] {r['rationale']}")
    if r["notes"]:
        console.print(f"\n[dim]Notes:[/dim]\n{r['notes']}")


@ideas_group.command("suggest")
@click.option("--max", "max_ideas", default=10, show_default=True)
def ideas_suggest(max_ideas):
    """AI analyst: ranked hypotheses from your stored data (app model, JS, recon diff, authz). Sends no traffic."""
    db, tid = _db_and_target()
    try:
        from ..ai.client import AIClient

        ai = AIClient()
    except Exception as e:
        error(f"AI unavailable: {e}")
        raise SystemExit(1)
    ids = board.suggest(db, tid, ai, max_ideas)
    if not ids:
        warn("The analyst had no new ideas (or declined). Import more traffic or run recon, then try again.")
        return
    success(f"{len(ids)} new idea(s) from the analyst. Review them: mewtwo ideas")

"""mewtwo plan — the objective graph between surface mapping and hunt explore.

`mewtwo plan` shows the committed plan and its ready frontier. `mewtwo plan build` asks the model to
sequence the mapped vectors into one. The plan sends no traffic; it only decides order.
"""

from __future__ import annotations

import click
from rich.table import Table

from ... import config
from ...db import get_db
from ...storage.plan import PlanRepository
from ...utils.console import console, error, info, success
from . import graph as pg


def _db_and_target():
    db = get_db(config.db_path())
    targets = list(db["targets"].rows)
    if not targets:
        raise click.ClickException("No target in workspace. Run: mewtwo init <name>")
    return db, targets[0]


_STATUS_COLOR = {"pending": "white", "in-progress": "yellow", "passed": "green",
                 "blocked": "red", "out-of-scope": "dim"}


@click.group("plan", invoke_without_command=True)
@click.pass_context
def plan_group(ctx):
    """Objective graph (OPPLAN-lite). `mewtwo plan` shows it. Sends no traffic."""
    if ctx.invoked_subcommand:
        return
    db, target = _db_and_target()
    objectives = PlanRepository(db).for_target(target["id"])
    if not objectives:
        info("No plan yet. Map the surface, then: [bold]mewtwo plan build[/bold].")
        return

    objectives.sort(key=lambda o: (o.priority, o.title))
    t = Table("#", "Status", "Bug class", "Objective", "Blocked by", "Outcome")
    for o in objectives:
        colour = _STATUS_COLOR.get(o.status, "white")
        t.add_row(str(o.priority), f"[{colour}]{o.status}[/{colour}]", o.bug_class,
                  o.title[:48], ", ".join(o.blocked_by) or "—", o.outcome or "—")
    console.print(t)

    frontier = pg.ready_frontier(objectives)
    if frontier:
        info(f"Ready now ({len(frontier)}): " + ", ".join(o.title[:30] for o in frontier[:5]))
        info("Work them: [bold]mewtwo hunt explore[/bold] (drives from this plan when one exists).")
    else:
        info("Nothing ready on the frontier (all pending objectives wait on a predecessor).")


@plan_group.command("build")
@click.option("--max-objectives", default=20, show_default=True, help="Cap on objectives in the plan.")
@click.option("--replan", is_flag=True, help="Rebuild pending work; keep objectives already passed or in progress.")
def plan_build(max_objectives, replan):
    """Sequence the mapped attack vectors into an ordered objective graph (judgment-tier AI).

    Reads the surface and derived chain hints and sends them to the model; sends no traffic to the
    target. Needs the AI (ANTHROPIC_API_KEY)."""
    from ...modules.ai.client import AIClient
    from .graph import PlanValidationError
    from .planner import run_plan

    db, target = _db_and_target()
    if not list(db["attack_vectors"].rows_where("target_id = ?", [target["id"]])):
        error("No attack vectors to plan. Run [bold]mewtwo surface map[/bold] first.")
        raise SystemExit(1)
    try:
        ai = AIClient()
    except RuntimeError as e:
        error(str(e))
        raise SystemExit(1)

    try:
        objectives = run_plan(target["id"], config.db_path(), ai,
                              max_objectives=max_objectives, replan=replan)
    except PlanValidationError as e:
        error(f"The model returned an invalid plan graph: {e}")
        raise SystemExit(1)

    if not objectives:
        info("The model proposed no objectives.")
        return
    success(f"Plan {'replanned' if replan else 'built'}: {len(objectives)} objective(s).")
    info("See it: [bold]mewtwo plan[/bold]")


@plan_group.command("clear")
def plan_clear():
    """Remove the committed plan for this target."""
    db, target = _db_and_target()
    db["objectives"].delete_where("target_id = ?", [target["id"]])
    success("Plan cleared.")

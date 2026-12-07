"""mewtwo auto — autonomous mode. Drives Mewtwo's own phases inside the scope guard, then ranks chains.

AI key present → the agent can also narrate and re-rank. No key → it runs rule-based (an AI "trial" feature degrades,
it does not disappear). It never submits and never replays write methods on its own.
"""

from __future__ import annotations

import click

from ... import config
from ...db import get_db
from ...utils.console import console, info, success, warn
from . import agent as ag


def _db_and_target():
    db = get_db(config.db_path())
    targets = list(db["targets"].rows)
    if not targets:
        raise click.ClickException("No target in workspace. Run: mewtwo init <name>")
    return db, dict(targets[0])


def ai_on() -> bool:
    return bool(config.anthropic_api_key())


@click.command("auto")
@click.option("--level", type=click.Choice(["observe", "safe", "active"]), default="observe", show_default=True,
              help="observe = no traffic (plan only); safe = GET only; active = payload checks too.")
@click.option("--max-requests", type=int, default=None, help=f"Request budget (default trial: {ag.TRIAL['max_requests']}).")
@click.option("--max-time", "max_time", type=int, default=None, help=f"Time budget in seconds (default: {ag.TRIAL['max_seconds']}).")
@click.option("--max-actions", type=int, default=None, help=f"How many phases to run (default: {ag.TRIAL['max_actions']}).")
@click.option("--yes", "-y", is_flag=True, help="Auto-approve every checkpoint (unattended runs).")
def auto_cmd(level, max_requests, max_time, max_actions, yes):
    """Let Mewtwo plan and drive the next phases itself, within scope and a budget."""
    db, target = _db_and_target()
    lvl = ag.Level.parse(level)

    console.print(f"[bold #ff4fd8]autonomous mode[/]  ·  level [bold]{level}[/]  ·  target [bold]{target['name']}[/]")
    if ai_on():
        info("AI key found: the agent will narrate and re-rank its plan.")
    else:
        warn("No AI key — running rule-based (autonomous AI is a trial add-on). Core hunting is unaffected.")
    if lvl == ag.Level.OBSERVE:
        info("Observe level: planning only, no requests will be sent.")
    elif not yes:
        info("You'll be asked before each phase that sends traffic. Ctrl+C stops at any time.")

    budget = ag.Budget(
        max_requests=max_requests if max_requests is not None else ag.TRIAL["max_requests"],
        max_seconds=max_time if max_time is not None else ag.TRIAL["max_seconds"],
        max_actions=max_actions if max_actions is not None else ag.TRIAL["max_actions"],
    )

    def confirm(action: ag.Action) -> bool:
        if yes:
            return True
        return click.confirm(f"   → run {action.phase} ({action.title})?", default=True)

    agent = ag.Agent(db, target, lvl, budget, confirm, emit=lambda m: console.print("  " + m))
    console.print()
    steps = agent.run()

    # Report
    console.print("\n[bold]Run summary[/bold]")
    for s in steps:
        mark = {"done": "[green]✓[/]", "skipped": "[yellow]↷[/]", "blocked": "[red]✗[/]", "budget": "[red]■[/]"}[s.status]
        tail = f" [dim]{s.note}[/dim]" if s.note else ""
        console.print(f"  {mark} {s.action.phase}: {s.action.title}{tail}")

    chains = next((s.result["chains"] for s in steps if s.result and "chains" in s.result), [])
    if chains:
        console.print("\n[bold #ff4fd8]Top chains to test by hand[/] [dim](full list: mewtwo graph chains)[/dim]")
        for i, c in enumerate(chains[:5], 1):
            console.print(f"  [bold]{i}.[/] {c['title']}  [dim](score {c['score']})[/dim]")
            console.print(f"     [dim]test:[/dim] {c['test']}")
    else:
        info("No chains yet. Give it more to work with (add test identities, raise --level), then re-run.")
    success("Done. Nothing was submitted; review findings with: mewtwo findings list")

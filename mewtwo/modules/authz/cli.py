"""mewtwo authz — the authorization matrix (multi-account replay)."""

from __future__ import annotations

import asyncio
import json
import uuid

import click
from rich.table import Table

from ... import config
from ...db import get_db
from ...utils.console import console, info, success, warn


def _db_and_target():
    db = get_db(config.db_path())
    targets = list(db["targets"].rows)
    if not targets:
        raise click.ClickException("No target in workspace. Run: mewtwo init <name>")
    return db, targets[0]["id"]


@click.group("authz")
def authz_group():
    """Replay your traffic as other test accounts and find IDOR / broken access control."""


@authz_group.group("session")
def session_group():
    """Identities to replay as (test accounts you own)."""


@session_group.command("add")
@click.argument("name")
@click.option("--header", "headers", multiple=True, required=True,
              help="Auth header for this identity, e.g. 'Cookie: session=...' or 'Authorization: Bearer ...'. Repeatable.")
@click.option("--notes", default="")
def session_add(name, headers, notes):
    """Add or replace a session. Stored locally in the workspace DB; use test accounts only."""
    db, tid = _db_and_target()
    if name == "anonymous":
        raise click.BadParameter("'anonymous' is built in (no auth headers).")
    hdrs = {}
    for h in headers:
        if ":" not in h:
            raise click.BadParameter(f"header must look like 'Name: value', got {h!r}")
        k, v = h.split(":", 1)
        hdrs[k.strip()] = v.strip()
    db["authz_sessions"].delete_where("target_id = ? AND name = ?", [tid, name])
    db["authz_sessions"].insert({"id": str(uuid.uuid4()), "target_id": tid, "name": name,
                                 "headers_json": json.dumps(hdrs), "notes": notes}, pk="id")
    success(f"Session '{name}' saved ({', '.join(hdrs)}). Tokens live only in this workspace's DB.")


@session_group.command("list")
def session_list():
    from .matrix import sessions

    db, tid = _db_and_target()
    t = Table("Name", "Headers")
    for s in sessions(db, tid):
        t.add_row(s["name"], ", ".join(f"{k}: {v[:12]}…" for k, v in s["headers"].items()))
    t.add_row("anonymous", "(built in: no auth headers)")
    console.print(t)


@session_group.command("remove")
@click.argument("name")
def session_remove(name):
    db, tid = _db_and_target()
    db["authz_sessions"].delete_where("target_id = ? AND name = ?", [tid, name])
    success(f"Session '{name}' removed.")


@authz_group.command("run")
@click.option("--session", "only", multiple=True, help="Only replay as these sessions (anonymous always runs).")
@click.option("--unsafe-methods", is_flag=True,
              help="Also replay POST/PUT/PATCH/DELETE. These can change data: only on accounts you own.")
@click.option("--limit", default=500, show_default=True, help="Max captured requests to replay.")
def authz_run(only, unsafe_methods, limit):
    """Replay captured requests as each session + anonymous; report same-data responses as draft findings."""
    from .matrix import run_matrix

    db, tid = _db_and_target()
    if not db["traffic"].count:
        info("No traffic yet. First: mewtwo app import capture.har --session alice")
        return
    if unsafe_methods:
        warn("Replaying state-changing methods. Only do this with test accounts you own.")
    c = asyncio.run(run_matrix(db, tid, list(only) or None, unsafe_methods, limit))
    success(f"Replayed {c['requests']} request(s): same {c['same']} · denied {c['denied']} · "
            f"different {c['different']} · public {c['public']} · errors {c['error']}")
    if c["findings"]:
        warn(f"{c['findings']} access-control candidate(s) saved as draft findings: mewtwo findings list")
    else:
        info("No access-control candidates this run.")


@authz_group.command("matrix")
def authz_matrix():
    """Endpoint × identity table from the latest runs (same = candidate, public = expected)."""
    db, tid = _db_and_target()
    rows = list(db["authz_results"].rows_where("target_id = ?", [tid], order_by="run_at"))
    if not rows:
        info("No results yet. Run: mewtwo authz run")
        return
    names = sorted({r["session"] for r in rows})
    cells: dict[tuple, dict] = {}
    for r in rows:  # later runs overwrite earlier ones
        cells.setdefault((r["method"], r["template"], r["owner"]), {})[r["session"]] = r["verdict"]
    style = {"same": "[bold red]same[/bold red]", "denied": "[green]denied[/green]", "public": "[dim]public[/dim]",
             "different": "different", "error": "[yellow]error[/yellow]"}
    t = Table("Method", "Endpoint", "Owner", *names)
    for (m, tpl, owner), v in sorted(cells.items(), key=lambda kv: kv[0][1]):
        t.add_row(m, tpl, owner or "?", *[style.get(v.get(n, ""), v.get(n, "—")) for n in names])
    console.print(t)

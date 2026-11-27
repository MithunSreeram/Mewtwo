"""mewtwo app — build the app model from traffic you captured (HAR / Burp)."""

from __future__ import annotations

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


@click.group("app")
def app_group():
    """App model from real traffic: import HAR/Burp, list endpoints (incl. unvisited JS routes)."""


@app_group.command("import")
@click.argument("file", type=click.Path(exists=True, dir_okay=False))
@click.option("--session", "-s", default="", help="Who was logged in while capturing (e.g. alice). Used by authz.")
def app_import(file, session):
    """Import a HAR file (browser dev tools > Save all as HAR) or Burp XML (Save items). Sends nothing."""
    from .model import import_file

    db, tid = _db_and_target()
    stored, oos = import_file(db, tid, file, session)
    success(f"Imported {stored} request(s)" + (f" as {session}" if session else "") + ".")
    if oos:
        warn(f"{oos} of them are out of scope: kept for reference, never replayed.")
    from ..recon.snapshots import take

    take(db, tid, f"app import {file}")


@app_group.command("endpoints")
@click.option("--unvisited", is_flag=True, help="Only routes seen in JS but never in your traffic.")
def app_endpoints(unvisited):
    """Endpoints grouped by method + path template, with ID-like params (IDOR candidates)."""
    from .model import endpoints

    db, tid = _db_and_target()
    rows = [e for e in endpoints(db, tid) if not unvisited or not e["visited"]]
    if not rows:
        info("No endpoints yet. Import traffic: mewtwo app import capture.har --session alice")
        return
    t = Table("Method", "Host", "Template", "Hits", "Params", "ID params", "Seen as", "Note")
    for e in rows:
        note = "unvisited (from JS) — test first" if not e["visited"] else ("" if e["in_scope"] else "out of scope")
        t.add_row(e["method"], e["host"], e["template"], str(e["hits"]), ", ".join(e["params"])[:40],
                  ", ".join(e["id_params"]), ", ".join(e["sessions"]), note)
    console.print(t)

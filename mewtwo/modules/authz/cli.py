"""mewtwo authz — the authorization matrix (multi-account replay)."""

from __future__ import annotations

import asyncio
import json
import re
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


@authz_group.group("object")
def object_group():
    """Objects a test account owns, for the cross-account id-swap probe (BOLA / IDOR)."""


@object_group.command("add")
@click.argument("url")
@click.option("--owner", required=True, help="The test account that owns this object (an auth/authz identity).")
@click.option("--label", default="", help="A human label, e.g. \"alice's order\".")
@click.option("--method", default="GET", show_default=True,
              help="Only safe methods are ever sent (GET/HEAD/OPTIONS).")
def object_add(url, owner, label, method):
    """Register an object URL the owner account legitimately sees. The probe only ever GETs it."""
    from ...models.authz import SAFE_METHODS, ObjectRef
    from ...storage.authz import ObjectRepository

    if method.upper() not in SAFE_METHODS:
        raise click.BadParameter(f"--method must be one of {', '.join(sorted(SAFE_METHODS))} "
                                 "(the probe is read-only).")
    db, tid = _db_and_target()
    repo = ObjectRepository(db)
    repo.remove(tid, owner=owner, url=url)
    repo.upsert(ObjectRef(target_id=tid, owner=owner, url=url, label=label, method=method.upper()))
    success(f"Object for '{owner}' saved: {url}")
    info("Add another account's object, then: mewtwo authz idswap")


@object_group.command("list")
def object_list():
    """List registered objects (grouped by owner)."""
    from ...storage.authz import ObjectRepository

    db, tid = _db_and_target()
    objs = ObjectRepository(db).for_target(tid)
    if not objs:
        info("No objects yet. Add one: mewtwo authz object add <url> --owner <account>")
        return
    t = Table("Owner", "Method", "URL", "Label", "Source")
    for o in sorted(objs, key=lambda o: (o.owner, o.url)):
        t.add_row(o.owner, o.method, o.url[:60], o.label[:24],
                  "discovered" if o.discovered else "manual")
    console.print(t)


@object_group.command("remove")
@click.argument("url")
@click.option("--owner", default=None)
def object_remove(url, owner):
    """Remove a registered object (optionally only for one owner)."""
    from ...storage.authz import ObjectRepository

    db, tid = _db_and_target()
    n = ObjectRepository(db).remove(tid, owner=owner, url=url)
    success(f"Removed {n} object(s).")


@object_group.command("discover")
def object_discover():
    """Turn id-bearing captured traffic into objects, one per (session, url) with status 200.

    Reads the same traffic the authz matrix uses (imported via `mewtwo app import ... --session`),
    so each 200 an identity fetched for an id-bearing URL becomes that account's object."""
    from ...models.authz import ObjectRef
    from ...storage.authz import ObjectRepository

    db, tid = _db_and_target()
    repo = ObjectRepository(db)
    added = 0
    for r in db["traffic"].rows_where(
        "target_id = ? AND in_scope = 1 AND status = 200 AND method = 'GET' AND session != ''", [tid]
    ):
        if not _is_id_bearing(r["url"]):
            continue
        if repo.remove(tid, owner=r["session"], url=r["url"]) == 0:
            pass
        repo.upsert(ObjectRef(target_id=tid, owner=r["session"], url=r["url"],
                              label=f"{r['session']} · {r.get('template') or ''}".strip(" ·"),
                              discovered=True))
        added += 1
    if added:
        success(f"Registered {added} object(s) from captured traffic. See: mewtwo authz object list")
    else:
        info("No id-bearing 200 traffic with a session tag to turn into objects.")


_ID_SEGMENT = re.compile(
    r"/(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)", re.I)
_ID_PARAM = re.compile(
    r"(?:^|[?&])(id|user_id|uid|account_id|order_id|invoice_id|ticket_id|record_id|item_id|uuid)="
    r"([^&]+)", re.I)


def _is_id_bearing(url: str) -> bool:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    if _ID_SEGMENT.search(parts.path):
        return True
    return bool(_ID_PARAM.search("?" + parts.query))


@authz_group.command("idswap")
@click.option("--account", "accounts", multiple=True,
              help="Only swap between these accounts (default: every account that owns an object).")
@click.option("--template", "templates", multiple=True,
              help="Only probe objects on these endpoint paths, e.g. /api/orders. Repeatable.")
@click.option("--limit", default=200, show_default=True, help="Max objects to probe.")
def authz_idswap(accounts, templates, limit):
    """Cross-account id-swap probe: have each account try to read the others' objects (read-only).

    Reports a leak (another account gets the owner's object) as a draft IDOR / BOLA finding. A proper
    denial or a public endpoint is not reported. Honours --dry-run (nothing is sent)."""
    from .idswap import run_idswap

    db, tid = _db_and_target()
    counts, _ = asyncio.run(run_idswap(
        db, tid, list(accounts) or None,
        only_templates=list(templates) or None, limit=limit,
    ))
    if not counts["objects"]:
        return
    success(f"Checked {counts['objects']} object(s), {counts['checks']} cross-account read(s): "
            f"leaks {counts['leaks']} · denied {counts['denied']} · different {counts['different']} · "
            f"public {counts['public']} · owner-errors {counts['owner_error']}")
    if counts["findings"]:
        warn(f"{counts['findings']} BOLA/IDOR candidate(s) saved as draft findings: mewtwo findings list")
    else:
        info("No cross-account leaks this run.")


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

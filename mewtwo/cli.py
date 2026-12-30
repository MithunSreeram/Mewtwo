"""Mewtwo CLI — root command group and workspace management."""

from __future__ import annotations

import click
from rich.table import Table

from . import __version__
from . import config
from .db import get_db
from .utils.console import console, error, info, success, warn
from .utils.validators import slugify


# ---------------------------------------------------------------------------
# Root group
# ---------------------------------------------------------------------------

@click.group(invoke_without_command=True)
@click.version_option(__version__, prog_name="mewtwo")
@click.option("--dry-run", is_flag=True, help="Send nothing to the target: log what would be sent instead.")
@click.pass_context
def cli(ctx, dry_run):
    """Mewtwo — AI-assisted bug bounty toolkit.

    Every request goes through the scope guard: out-of-scope rules always win,
    the program's rate limit and headers are applied, and each request is logged
    to <workspace>/requests.jsonl. Use --dry-run to see what would be sent.

    \b
    Workflow:
      mewtwo init <target>     Create a workspace
      mewtwo recon run         Enumerate attack surface
      mewtwo surface map       Map attack vectors
      mewtwo hunt run          Hunt for vulnerabilities
      mewtwo findings list     Review findings
      mewtwo report generate   Generate report
    """
    from . import guard

    guard.configure(dry_run=dry_run, policy=None)
    if ctx.invoked_subcommand is None:
        from .banner import render

        render(console, __version__)


@cli.command("banner")
def banner_cmd():
    """Show the Mewtwo start screen."""
    from .banner import render

    render(console, __version__)


# ---------------------------------------------------------------------------
# Workspace management
# ---------------------------------------------------------------------------

@cli.command("init")
@click.argument("name")
@click.option("--platform", default="", help="e.g. hackerone, bugcrowd, private")
@click.option("--program-url", default="")
@click.option("--domain", "-d", default="", help="Root domain to recon (e.g. example.com)")
def init_cmd(name, platform, program_url, domain):
    """Create a new workspace and set it as active."""
    from .models.target import Target
    from .storage.targets import TargetRepository

    slug = slugify(name)
    ws = config.workspace_path(slug)

    if ws.exists():
        warn(f"Workspace '{slug}' already exists. Switching to it.")
        config.set_active_workspace(slug)
        return

    ws.mkdir(parents=True, exist_ok=True)
    (ws / "reports").mkdir(exist_ok=True)
    (ws / "evidence").mkdir(exist_ok=True)

    db = get_db(config.db_path(ws))

    target = Target(
        name=name,
        slug=slug,
        platform=platform,
        program_url=program_url,
    )

    # Store root domain hint on the target row
    repo = TargetRepository(db)
    repo.upsert(target)

    db["targets"].update(target.id, {"root_domain": domain})

    config.set_active_workspace(slug)
    success(f"Workspace created: [bold]{slug}[/bold]")
    console.print(f"  DB: [dim]{config.db_path(ws)}[/dim]")
    console.print(f"\nNext: [bold]mewtwo scope add '*.<domain>' --type in[/bold]")
    console.print(f"Then: [bold]mewtwo recon run -d {domain or '<root-domain>'}[/bold]")


@cli.command("use")
@click.argument("name")
def use_cmd(name):
    """Switch active workspace."""
    slug = slugify(name)
    try:
        config.set_active_workspace(slug)
        success(f"Active workspace → [bold]{slug}[/bold]")
    except FileNotFoundError:
        error(f"Workspace '{slug}' not found. Run [bold]mewtwo list[/bold] to see available.")
        raise SystemExit(1)


@cli.command("list")
def list_cmd():
    """List all workspaces."""
    ws_dir = config.workspaces_dir()
    active = config.active_workspace()

    workspaces = [d for d in ws_dir.iterdir() if d.is_dir()]
    if not workspaces:
        info("No workspaces yet. Run [bold]mewtwo init <target>[/bold].")
        return

    t = Table("", "Name", "Target", "Findings", "DB Size")
    for ws in sorted(workspaces):
        is_active = active and ws.resolve() == active.resolve()
        marker = "[green]▶[/green]" if is_active else " "
        db_p = ws / "mewtwo.db"
        findings_count = 0
        target_name = ws.name

        if db_p.exists():
            import sqlite_utils
            db = sqlite_utils.Database(db_p)
            try:
                targets = list(db["targets"].rows)
                if targets:
                    target_name = targets[0]["name"]
                findings_count = db["findings"].count if "findings" in db.table_names() else 0
            except Exception:
                pass
            size = f"{db_p.stat().st_size // 1024}KB"
        else:
            size = "—"

        t.add_row(marker, ws.name, target_name, str(findings_count), size)

    console.print(t)


@cli.command("status")
def status_cmd():
    """Show current workspace status and phase summary."""
    ws = config.active_workspace()
    if not ws:
        info("No active workspace. Run [bold]mewtwo init <target>[/bold].")
        return

    db = get_db(config.db_path(ws))
    targets = list(db["targets"].rows)
    if not targets:
        error("Workspace has no target record.")
        return

    target = targets[0]
    tid = target["id"]

    # Counts
    def count(table: str, where: str = "", params: list | None = None) -> int:
        if table not in db.table_names():
            return 0
        if where:
            return db[table].count_where(where, params or [])
        return db[table].count

    subs_total = count("subdomains", "target_id = ?", [tid])
    subs_alive = count("subdomains", "target_id = ? AND is_alive = 1", [tid])
    urls = count("urls", "target_id = ?", [tid])
    vectors = count("attack_vectors", "target_id = ?", [tid])
    vectors_checked = count("attack_vectors", "target_id = ? AND checked = 1", [tid])
    findings = count("findings", "target_id = ?", [tid])

    console.print(f"\n[bold]Active Workspace:[/bold] {ws.name}")
    console.print(f"[bold]Target:[/bold] {target['name']}")
    if target.get("platform"):
        console.print(f"[bold]Platform:[/bold] {target['platform']}")
    if target.get("program_url"):
        console.print(f"[bold]Program:[/bold] {target['program_url']}")

    console.print("\n[bold]Progress:[/bold]")
    console.print(f"  Subdomains:    {subs_alive}/{subs_total} alive")
    console.print(f"  URLs:          {urls}")
    console.print(f"  Attack Vectors:{vectors_checked}/{vectors} checked")
    console.print(f"  Findings:      {findings}")

    # Phase recommendation
    console.print()
    if subs_total == 0:
        console.print("[dim]Suggested next step:[/dim] [bold]mewtwo recon run[/bold]")
    elif vectors == 0:
        console.print("[dim]Suggested next step:[/dim] [bold]mewtwo surface map[/bold]")
    elif vectors_checked < vectors:
        console.print("[dim]Suggested next step:[/dim] [bold]mewtwo hunt run[/bold]")
    elif findings > 0:
        console.print("[dim]Suggested next step:[/dim] [bold]mewtwo report generate[/bold]")


# ---------------------------------------------------------------------------
# Scope management
# ---------------------------------------------------------------------------

@cli.group("scope")
def scope_group():
    """Manage target scope entries."""


@scope_group.command("add")
@click.argument("pattern")
@click.option("--type", "scope_type",
              type=click.Choice(["in", "out", "info"]), default="in")
@click.option("--notes", default="")
def scope_add(pattern, scope_type, notes):
    """Add a scope entry (e.g. '*.example.com')."""
    from .models.target import ScopeEntry, ScopeType
    from .storage.targets import ScopeRepository

    ws = config.require_active_workspace()
    db = get_db(config.db_path(ws))
    targets = list(db["targets"].rows)
    if not targets:
        error("No target in workspace.")
        raise SystemExit(1)

    from .guard import validate_pattern

    try:
        pattern = validate_pattern(pattern, block=scope_type == "out")["pattern"]
    except ValueError as e:
        error(str(e))
        raise SystemExit(1)
    type_map = {"in": ScopeType.IN_SCOPE, "out": ScopeType.OUT_OF_SCOPE, "info": ScopeType.INFORMATIONAL}
    entry = ScopeEntry(
        target_id=targets[0]["id"],
        pattern=pattern,
        scope_type=type_map[scope_type],
        notes=notes,
    )
    ScopeRepository(db).add(entry)
    from . import guard

    guard.configure(policy=None)  # reload scope on next request
    success(f"Scope entry added: [{scope_type}] {pattern}")


@scope_group.command("remove")
@click.argument("pattern")
def scope_remove(pattern):
    """Remove a scope entry."""
    from .storage.targets import ScopeRepository

    ws = config.require_active_workspace()
    db = get_db(config.db_path(ws))
    targets = list(db["targets"].rows)
    if not targets:
        error("No target.")
        raise SystemExit(1)

    ScopeRepository(db).remove(targets[0]["id"], pattern)
    success(f"Scope entry removed: {pattern}")


@scope_group.command("list")
def scope_list():
    """List all scope entries."""
    from .storage.targets import ScopeRepository

    ws = config.require_active_workspace()
    db = get_db(config.db_path(ws))
    targets = list(db["targets"].rows)
    if not targets:
        error("No target.")
        raise SystemExit(1)

    entries = ScopeRepository(db).for_target(targets[0]["id"])
    if not entries:
        info("No scope entries. Run [bold]mewtwo scope add <pattern>[/bold].")
        return

    t = Table("Pattern", "Type", "Notes")
    for e in entries:
        t.add_row(e["pattern"], e["scope_type"], e.get("notes", ""))
    console.print(t)


@scope_group.command("check")
@click.argument("url")
def scope_check(url):
    """Would the scope guard allow a request to URL? Shows the rule that decided."""
    from . import guard

    ok, reason = guard.policy().scope.check(url)
    (success if ok else warn)(f"{'ALLOWED' if ok else 'BLOCKED'}: {url} — {reason}")
    if not ok:
        raise SystemExit(1)


# ---------------------------------------------------------------------------
# Program profile (rate limit, headers, rules)
# ---------------------------------------------------------------------------

@cli.group("program")
def program_group():
    """Program rules the scope guard enforces: rate limit, required headers, ineligible vuln types."""


def _program_row(db):
    import json

    targets = list(db["targets"].rows)
    if not targets:
        error("No target in workspace.")
        raise SystemExit(1)
    tid = targets[0]["id"]
    rows = list(db["program"].rows_where("target_id = ?", [tid]))
    row = rows[0] if rows else {"target_id": tid, "rate_limit": None, "headers": "{}", "excluded_vulns": "[]", "notes": ""}
    row["headers_d"] = json.loads(row.get("headers") or "{}")
    row["excluded_l"] = json.loads(row.get("excluded_vulns") or "[]")
    return row


@program_group.command("set")
@click.option("--rate", type=float, help="Max requests per second (program rule).")
@click.option("--header", "headers", multiple=True, help="Required header, e.g. 'X-Bug-Bounty: myhandle'. Repeatable.")
@click.option("--exclude-vuln", "excluded", multiple=True, help="Vuln class the program won't pay for (e.g. 'Open Redirect'). Repeatable.")
@click.option("--notes", default=None, help="Program rules to remember (e.g. 'no automated scanning on api.*').")
def program_set(rate, headers, excluded, notes):
    """Set program rules for the active workspace (the dashboard's Program view saves the same row)."""
    from . import guard
    from .program_rules import parse_header_line, save_program

    db = get_db(config.db_path())
    row = _program_row(db)
    try:
        parsed = dict(parse_header_line(h) for h in headers) if headers else None
        kwargs = {"headers": parsed, "excluded": list(excluded) or None, "notes": notes}
        if rate is not None:
            if rate <= 0:
                raise ValueError("rate must be > 0")
            kwargs["rate"] = rate
        save_program(db, row["target_id"], **kwargs)
    except ValueError as e:
        raise click.BadParameter(str(e))
    guard.configure(policy=None)
    success("Program rules saved.")


@program_group.command("show")
def program_show():
    """Show the program rules and scope the guard enforces."""
    from . import guard

    db = get_db(config.db_path())
    row = _program_row(db)
    pol = guard.policy()
    console.print(f"[bold]Rate limit:[/bold] {pol.rate:g} req/s" + ("" if row["rate_limit"] else " (default)"))
    console.print(f"[bold]Headers:[/bold] {row['headers_d'] or '—'}")
    console.print(f"[bold]Ineligible vulns:[/bold] {', '.join(row['excluded_l']) or '—'}")
    console.print(f"[bold]Notes:[/bold] {row['notes'] or '—'}")
    console.print(f"[bold]In scope:[/bold] {', '.join(r.raw for r in pol.scope.allow) or '— (nothing is allowed yet)'}")
    console.print(f"[bold]Out of scope:[/bold] {', '.join(r.raw for r in pol.scope.deny) or '—'}")


@cli.command("requests")
@click.option("--last", default=20, show_default=True, help="How many recent log lines to show.")
def requests_cmd(last):
    """Show the request log: what was sent, blocked, or dry-run."""
    import json
    from collections import Counter

    log = config.require_active_workspace() / "requests.jsonl"
    if not log.exists():
        info("No requests logged yet.")
        return
    lines = [json.loads(l) for l in log.read_text().splitlines() if l.strip()]
    counts = Counter(l["action"] for l in lines)
    console.print("  ".join(f"[bold]{k}[/bold]: {v}" for k, v in counts.items()))
    t = Table("Time", "Action", "Method", "URL", "Status / reason")
    for l in lines[-last:]:
        t.add_row(l["ts"][11:19], l["action"], l.get("method", ""), l["url"][:70], str(l.get("status", l.get("reason", ""))))
    console.print(t)


# ---------------------------------------------------------------------------
# Register module CLIs
# ---------------------------------------------------------------------------

from .modules.recon.cli import recon_group
from .modules.surface.cli import surface_group
from .modules.plan.cli import plan_group
from .modules.hunt.cli import hunt_group
from .modules.findings.cli import findings_group
from .modules.report.cli import report_group
from .modules.ai.cli import ai_group
from .modules.app.cli import app_group
from .modules.authz.cli import authz_group
from .modules.auth.cli import auth_group
from .modules.ideas.cli import ideas_group
from .modules.graph.cli import graph_group
from .modules.auto.cli import auto_cmd

cli.add_command(recon_group)
cli.add_command(surface_group)
cli.add_command(plan_group)
cli.add_command(hunt_group)
cli.add_command(findings_group)
cli.add_command(report_group)
cli.add_command(ai_group)
cli.add_command(app_group)
cli.add_command(authz_group)
cli.add_command(auth_group)
cli.add_command(ideas_group)
cli.add_command(graph_group)
cli.add_command(auto_cmd)


@cli.command("export")
@click.argument("name", required=False, help="Workspace slug (defaults to active)")
@click.option("--output", "-o", type=click.Path(), help="Output .mewtwo archive path")
def export_cmd(name, output):
    """Export a workspace to a portable .mewtwo archive."""
    from .workspace_io import export_workspace

    if name:
        from .utils.validators import slugify
        ws = config.workspace_path(slugify(name))
    else:
        ws = config.require_active_workspace()

    dest = Path(output) if output else None
    export_workspace(ws, dest)


@cli.command("import")
@click.argument("archive", type=click.Path(exists=True))
@click.option("--overwrite", is_flag=True, help="Overwrite if workspace already exists")
@click.option("--no-activate", is_flag=True, help="Don't set imported workspace as active")
def import_cmd(archive, overwrite, no_activate):
    """Import a workspace from a .mewtwo archive."""
    from .workspace_io import import_workspace

    ws_dir = config.workspaces_dir()
    archive_path = Path(archive)

    if overwrite:
        # Try to detect slug and remove existing
        import tarfile, json, tempfile
        with tarfile.open(archive_path, "r:gz") as tar:
            with tempfile.TemporaryDirectory() as tmp:
                tar.extractall(tmp)
                manifest_path = Path(tmp) / "mewtwo-export" / "manifest.json"
                if manifest_path.exists():
                    slug = json.loads(manifest_path.read_text()).get("workspace_slug", "")
                    existing = ws_dir / slug
                    if existing.exists():
                        import shutil
                        shutil.rmtree(existing)
                        warn(f"Removed existing workspace: {slug}")

    try:
        slug = import_workspace(archive_path, ws_dir)
    except FileExistsError as e:
        error(str(e))
        raise SystemExit(1)

    if not no_activate:
        config.set_active_workspace(slug)
        success(f"Active workspace → [bold]{slug}[/bold]")


@cli.command("serve")
@click.option("--host", default="127.0.0.1", show_default=True,
              help="Bind address. Keep this on localhost.")
@click.option("--port", default=8000, show_default=True)
@click.option("--open/--no-open", "open_browser", default=True,
              help="Open the dashboard in your browser on startup.")
@click.option("--allow-host", "allow_hosts", multiple=True,
              help="Extra Host header value to accept (e.g. a VM IP). Repeatable.")
def serve_cmd(host, port, open_browser, allow_hosts):
    """Launch the local web dashboard (requires: pip install 'mewtwo[web]').

    Jobs started from the dashboard go through the same scope guard as the CLI.
    Use `mewtwo --dry-run serve` to run them without sending anything to the target.
    """
    try:
        import uvicorn

        from .web.app import _DEFAULT_ALLOWED_HOSTS, create_app
    except ImportError:
        error("Web UI dependencies missing. Install with: pip install 'mewtwo[web]'")
        raise SystemExit(1)

    is_localhost = host in ("127.0.0.1", "localhost", "::1")
    if not is_localhost:
        warn(
            f"Binding to {host} exposes the dashboard beyond localhost. Anyone who sees the link "
            "below can launch scans and read findings, and it travels over plain HTTP. Only do this "
            "on a trusted network. Prefer the 127.0.0.1 bind and an SSH tunnel "
            f"(ssh -L {port}:localhost:{port} user@host)."
        )

    # Host allowlist (anti DNS-rebinding). Add the bind host and any --allow-host values so
    # legitimate direct access works; the loopback guard stays on only for the localhost bind.
    allowed = list(_DEFAULT_ALLOWED_HOSTS) + [host] + list(allow_hosts)
    # A fresh random token each launch: every API call and the live log need it, so other programs and
    # users on this machine (or network, with --host) can't drive the dashboard. It rides in the URL
    # fragment, which browsers never send to the server.
    import secrets

    token = secrets.token_urlsafe(32)
    app = create_app(allowed_hosts=allowed, loopback_only=is_localhost, token=token)

    from . import guard

    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}/#token={token}"
    success(f"Mewtwo dashboard → [bold]{url}[/bold]  (Ctrl-C to stop)")
    info("The link works only for this run. Keep it to yourself: it's the dashboard's key.")
    if guard._dry_run_flag:
        info("Dry-run: jobs started from the dashboard send nothing to the target.")

    if open_browser:
        import threading
        import time
        import webbrowser

        def _open():
            time.sleep(1.2)
            try:
                webbrowser.open(url)
            except Exception:
                pass

        threading.Thread(target=_open, daemon=True).start()

    uvicorn.run(app, host=host, port=port, log_level="warning")


@cli.command("dashboard")
def dashboard_cmd():
    """Launch the interactive TUI dashboard (requires: pip install 'mewtwo[tui]')."""
    try:
        from .tui import launch_dashboard
        launch_dashboard()
    except ImportError as e:
        error(str(e))
        raise SystemExit(1)

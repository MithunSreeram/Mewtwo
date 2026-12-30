"""mewtwo recon — reconnaissance command group."""

from __future__ import annotations

import asyncio

import click
from rich.table import Table

from ... import config
from ...db import get_db
from ...storage.recon import ReconRepository
from ...storage.targets import TargetRepository
from ...utils.console import console, error, info, success


def _load_auth(db, target_id, name):
    from ...modules.auth.session import AuthError, load_auth

    try:
        return load_auth(db, target_id, name)
    except AuthError as e:
        error(str(e))
        raise SystemExit(1)


def _get_workspace_and_target():
    ws = config.require_active_workspace()
    db = get_db(config.db_path(ws))
    targets = list(db["targets"].rows)
    if not targets:
        error("No target in workspace. Run [bold]mewtwo init[/bold] first.")
        raise SystemExit(1)
    return ws, db, targets[0]


@click.group("recon")
def recon_group():
    """Reconnaissance — subdomains, ports, tech, URLs, JS analysis."""


@recon_group.command("run")
@click.option("--domain", "-d", help="Root domain to recon (defaults to target slug)")
@click.option("--only", multiple=True,
              type=click.Choice(["subdomains", "ports", "tech", "urls", "js", "wayback"]))
@click.option("--passive-only", is_flag=True, help="Skip active enumeration tools")
@click.option("--no-ai", is_flag=True, help="Skip AI analysis pass")
@click.option("--as", "as_session", default="",
              help="Crawl while logged in as this auth profile (mewtwo auth profile ...).")
def run_recon(domain, only, passive_only, no_ai, as_session):
    """Run all recon steps against the active target."""
    from ...models.target import Target
    from .runner import run_full_recon

    ws, db, target_row = _get_workspace_and_target()

    target = Target(
        id=target_row["id"],
        name=target_row["name"],
        slug=target_row["slug"],
        platform=target_row.get("platform", ""),
    )

    root_domain = domain or target_row.get("root_domain")
    if not root_domain:
        raise click.UsageError("No root domain for this workspace. Pass it with: mewtwo recon run -d example.com")

    scope_rows = list(db["scope"].rows_where("target_id = ? AND scope_type = 'in_scope'", [target.id]))
    scope_patterns = [r["pattern"] for r in scope_rows]
    if not scope_patterns:
        raise click.UsageError(
            f"No in-scope rules yet, so the scope guard would block everything. Add them first, e.g.:\n"
            f"  mewtwo scope add '{root_domain}' --type in\n  mewtwo scope add '*.{root_domain}' --type in"
        )

    steps = set(only) if only else None
    info(f"Starting recon for [bold]{target.name}[/bold] ({root_domain})")

    auth = _load_auth(db, target.id, as_session) if as_session else None

    summary = asyncio.run(run_full_recon(
        target=target,
        db_path=config.db_path(ws),
        scope_patterns=scope_patterns,
        steps=steps,
        passive_only=passive_only,
        use_ai=not no_ai,
        domain=root_domain,
        auth=auth,
    ))

    console.print("\n[bold]Recon Summary:[/bold]")
    for k, v in summary.items():
        console.print(f"  {k}: [info]{v}[/info]")
    from .snapshots import take

    take(db, target.id, "recon run")
    console.print("[dim]Snapshot saved. See what changed since last time: mewtwo recon diff[/dim]")


@recon_group.command("subdomains")
@click.option("--domain", "-d", required=True, help="Domain to enumerate")
@click.option("--passive-only", is_flag=True)
def subdomains_cmd(domain, passive_only):
    """Enumerate subdomains for a domain."""
    from .subdomains import run_subdomain_enum

    ws, db, target_row = _get_workspace_and_target()
    repo = ReconRepository(db)

    subs = asyncio.run(run_subdomain_enum(target_row["id"], domain, passive_only=passive_only))
    for s in subs:
        repo.upsert_subdomain(s)

    table = Table("Hostname", "Alive", "Status", title=f"Subdomains — {domain}")
    for s in sorted(subs, key=lambda x: (not x.is_alive, x.hostname)):
        table.add_row(
            s.hostname,
            "[green]✓[/green]" if s.is_alive else "[dim]✗[/dim]",
            str(s.status_code) if s.status_code else "—",
        )
    console.print(table)
    success(f"Saved {len(subs)} subdomains.")


@recon_group.command("ports")
@click.argument("host")
@click.option("--top-ports", default=1000, show_default=True)
@click.option("--ports", "port_list", default="",
              help="Exact ports to try instead, e.g. 22,80,8000-8100.")
def ports_cmd(host, top_ports, port_list):
    """Port scan a specific host."""
    from .ports import scan_ports

    ws, db, target_row = _get_workspace_and_target()
    repo = ReconRepository(db)

    # Same rule as the recon run: only port-scan a host that is fully in scope. Port scans run outside
    # the HTTP scope guard, so this check (and the per-port one in ports.py) is the only thing between
    # a typo and scanning someone else's host.
    from urllib.parse import urlparse

    from ... import guard

    if "://" in host:
        host = urlparse(host).hostname or ""
    if not host or host.startswith("-"):
        raise click.ClickException("Give a hostname or IP address to scan.")
    scope = guard.policy().scope
    if not (scope.allows(f"https://{host}/") and scope.allows(f"http://{host}/")):
        error(f"{host} is not fully in scope, so it was not port-scanned. Check `mewtwo scope list`.")
        raise SystemExit(1)
    if guard.policy().dry_run:
        info(f"[dry-run] would port-scan {host}")
        return

    exact = _parse_port_list(port_list) if port_list else None
    ports = asyncio.run(scan_ports(target_row["id"], host, top_ports=top_ports, ports=exact))
    for p in ports:
        repo.upsert_port(p)

    if not ports:
        info("No open ports found.")
        return

    table = Table("Port", "Protocol", "Service", "Version", title=f"Open Ports — {host}")
    for p in sorted(ports, key=lambda x: x.port):
        table.add_row(str(p.port), p.protocol, p.service, p.version)
    console.print(table)
    success(f"{len(ports)} open ports saved.")


def _parse_port_list(text: str) -> list[int]:
    ports: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        lo, _, hi = part.partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            raise click.ClickException(f"{part!r} is not a port or a range like 8000-8100.")
        if not (1 <= a <= b <= 65535):
            raise click.ClickException(f"{part!r} is not within 1-65535.")
        ports.update(range(a, b + 1))
    if not ports:
        raise click.ClickException("Give at least one port, e.g. --ports 22,80,443.")
    return sorted(ports)


@recon_group.command("tech")
@click.argument("url")
def tech_cmd(url):
    """Fingerprint technologies at a URL."""
    from .tech import fingerprint_url

    ws, db, target_row = _get_workspace_and_target()
    repo = ReconRepository(db)

    techs = asyncio.run(fingerprint_url(target_row["id"], url))
    for t in techs:
        repo.upsert_tech(t)

    if not techs:
        info("No technologies fingerprinted.")
        return

    table = Table("Technology", "Version", "Category", "Confidence", title=f"Technologies — {url}")
    for t in techs:
        table.add_row(t.name, t.version, t.category, f"{t.confidence}%")
    console.print(table)


@recon_group.command("crawl")
@click.argument("url")
@click.option("--depth", default=3, show_default=True)
@click.option("--scope-only", is_flag=True)
@click.option("--as", "as_session", default="",
              help="Crawl while logged in as this auth profile (mewtwo auth profile ...).")
def crawl_cmd(url, depth, scope_only, as_session):
    """Crawl from a seed URL."""
    from .crawler import crawl

    ws, db, target_row = _get_workspace_and_target()
    repo = ReconRepository(db)

    scope_patterns = None
    if scope_only:
        scope_rows = list(db["scope"].rows_where(
            "target_id = ? AND scope_type = 'in_scope'", [target_row["id"]]
        ))
        scope_patterns = [r["pattern"] for r in scope_rows]

    auth = _load_auth(db, target_row["id"], as_session) if as_session else None
    urls = asyncio.run(crawl(target_row["id"], url, depth=depth, scope_patterns=scope_patterns,
                             auth=auth))
    for u in urls:
        repo.upsert_url(u)

    table = Table("URL", "Status", "Params", title=f"Crawl Results — {url}")
    for u in urls[:50]:
        table.add_row(u.url[:80], str(u.status_code or "—"), str(len(u.parameters)))
    console.print(table)
    if len(urls) > 50:
        console.print(f"[dim]... and {len(urls) - 50} more[/dim]")
    success(f"{len(urls)} URLs saved.")
    from .snapshots import take

    take(db, target_row["id"], f"crawl {url}")


@recon_group.command("js")
@click.argument("url")
def js_cmd(url):
    """Analyze a JavaScript file or page for secrets/endpoints."""
    from .js_analyzer import analyze_js_file, analyze_page_js

    ws, db, target_row = _get_workspace_and_target()
    repo = ReconRepository(db)

    if url.endswith(".js"):
        secrets = asyncio.run(analyze_js_file(target_row["id"], url))
    else:
        secrets = asyncio.run(analyze_page_js(target_row["id"], url))

    for s in secrets:
        repo.upsert_js_secret(s)

    if not secrets:
        info("No secrets or interesting endpoints found.")
        return

    table = Table("Type", "Value", "Confidence", "Source", title="JS Analysis Results")
    for s in secrets:
        table.add_row(s.secret_type, s.value[:60], s.confidence, s.source_url[:40])
    console.print(table)
    success(f"{len(secrets)} items saved.")


@recon_group.command("wayback")
@click.option("--domain", "-d", required=True, help="Domain to query")
@click.option("--no-subdomains", is_flag=True, help="Only query exact domain, not *.domain")
@click.option("--limit", default=10000, show_default=True, help="Max URLs to fetch")
def wayback_cmd(domain, no_subdomains, limit):
    """Harvest historical URLs from the Wayback Machine."""
    from .wayback import fetch_wayback_urls

    ws, db, target_row = _get_workspace_and_target()
    repo = ReconRepository(db)

    urls = asyncio.run(fetch_wayback_urls(
        target_row["id"], domain,
        include_subdomains=not no_subdomains,
        limit=limit,
    ))
    for u in urls:
        repo.upsert_url(u)

    if not urls:
        info("No historical URLs found.")
        return

    table = Table("URL", "Status", "Params", "Date", title=f"Wayback URLs — {domain}")
    for u in urls[:60]:
        table.add_row(
            u.url[:80],
            str(u.status_code or "—"),
            str(len(u.parameters)),
            u.discovered_at.strftime("%Y-%m-%d") if u.discovered_at else "—",
        )
    console.print(table)
    if len(urls) > 60:
        console.print(f"[dim]... and {len(urls) - 60} more[/dim]")
    success(f"{len(urls)} historical URLs saved.")


@recon_group.command("show")
@click.option("--type", "data_type",
              type=click.Choice(["subdomains", "ports", "tech", "urls", "js", "all"]),
              default="all")
def show_cmd(data_type):
    """Display recon data for the active target."""
    ws, db, target_row = _get_workspace_and_target()
    repo = ReconRepository(db)
    tid = target_row["id"]

    if data_type in ("subdomains", "all"):
        subs = repo.subdomains_for(tid)
        if subs:
            t = Table("Hostname", "Alive", "Status", title="Subdomains")
            for s in subs:
                t.add_row(s["hostname"],
                          "[green]✓[/green]" if s.get("is_alive") else "[dim]✗[/dim]",
                          str(s.get("status_code") or "—"))
            console.print(t)

    if data_type in ("ports", "all"):
        ports = repo.ports_for(tid)
        if ports:
            t = Table("Host", "Port", "Protocol", "Service", title="Ports")
            for p in ports:
                t.add_row(p["host"], str(p["port"]), p["protocol"], p["service"])
            console.print(t)

    if data_type in ("tech", "all"):
        techs = repo.techs_for(tid)
        if techs:
            t = Table("Host", "Technology", "Version", "Category", title="Technologies")
            for tech in techs:
                t.add_row(tech["host"], tech["name"], tech.get("version", ""), tech.get("category", ""))
            console.print(t)

    if data_type in ("urls", "all"):
        urls = repo.urls_for(tid)
        if urls:
            t = Table("URL", "Status", "Params", title="Discovered URLs")
            for u in urls[:100]:
                t.add_row(u["url"][:80], str(u.get("status_code") or "—"),
                          str(len(u.get("parameters", []))))
            console.print(t)
            if len(urls) > 100:
                console.print(f"[dim]... and {len(urls) - 100} more[/dim]")

    if data_type in ("js", "all"):
        secrets = repo.js_secrets_for(tid)
        if secrets:
            t = Table("Type", "Value", "Confidence", title="JS Secrets")
            for s in secrets:
                t.add_row(s["secret_type"], s["value"][:60], s.get("confidence", ""))
            console.print(t)


@recon_group.command("snapshots")
def snapshots_cmd():
    """List recon snapshots (one per recon run / crawl / traffic import)."""
    import json

    from .snapshots import history

    ws, db, target_row = _get_workspace_and_target()
    rows = history(db, target_row["id"])
    if not rows:
        info("No snapshots yet. They are taken after recon run, recon crawl and app import.")
        return
    t = Table("#", "ID", "When", "From", "Endpoints", "Subdomains")
    for i, r in enumerate(rows, 1):
        d = json.loads(r["data_json"])
        t.add_row(str(i), r["id"][:8], r["created_at"], r["label"], str(len(d.get("endpoints", []))),
                  str(len(d.get("subdomains", []))))
    console.print(t)


@recon_group.command("diff")
@click.option("--from", "frm", default=None, help="Older snapshot ID prefix (default: the one before the latest).")
@click.option("--to", "to", default=None, help="Newer snapshot ID prefix (default: the latest).")
@click.option("--json", "as_json", is_flag=True, help="Print the diff as JSON.")
def diff_cmd(frm, to, as_json):
    """What's new since the last snapshot: subdomains, ports, tech, endpoints, parameters, JS findings."""
    import json

    from .snapshots import diff, history

    ws, db, target_row = _get_workspace_and_target()
    rows = history(db, target_row["id"])
    if len(rows) < 2 and not (frm and to):
        info("Need at least two snapshots to compare. Run recon again later, then: mewtwo recon diff")
        return

    def pick(prefix, default):
        if not prefix:
            return default
        match = [r for r in rows if r["id"].startswith(prefix)]
        if not match:
            raise click.BadParameter(f"no snapshot starts with {prefix!r}")
        return match[-1]

    new = pick(to, rows[-1])
    old = pick(frm, rows[rows.index(new) - 1] if rows.index(new) > 0 else rows[0])
    d = diff(json.loads(old["data_json"]), json.loads(new["data_json"]))
    if as_json:
        click.echo(json.dumps({"from": old["id"], "to": new["id"], "changes": d}, indent=1))
        return
    console.print(f"[bold]{old['created_at']}[/bold] ({old['label']}) → [bold]{new['created_at']}[/bold] ({new['label']})")
    if not d:
        info("Nothing changed.")
        return
    for kind, ch in d.items():
        console.print(f"\n[bold]{kind}[/bold]  +{len(ch['added'])} / -{len(ch['removed'])}")
        for item in ch["added"][:50]:
            console.print(f"  [green]+ {item}[/green]")
        for item in ch["removed"][:20]:
            console.print(f"  [dim]- {item}[/dim]")

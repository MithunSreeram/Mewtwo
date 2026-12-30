"""Recon orchestrator — runs all steps and persists results."""

from __future__ import annotations

import asyncio
from pathlib import Path

from ... import guard
from ...db import get_db
from ...models.target import Target
from ...storage.recon import ReconRepository
from ...utils.console import console, info, success, warn
from .subdomains import run_subdomain_enum
from .ports import scan_many
from .tech import fingerprint_url
from .crawler import crawl
from .js_analyzer import analyze_page_js
from .wayback import fetch_wayback_urls


async def run_full_recon(
    target: Target,
    db_path: Path,
    scope_patterns: list[str],
    steps: set[str] | None = None,
    passive_only: bool = False,
    use_ai: bool = True,
    domain: str | None = None,
    auth=None,
) -> dict:
    """Run all recon steps. Returns summary counts dict.

    ``auth`` is an optional ``ScopedAuth``: when given, the active (crawl, tech, JS) steps run while
    logged in, so authenticated-only URLs are discovered. Credentials are host-bound and every
    request still goes through the scope guard."""
    if steps is None:
        steps = {"subdomains", "ports", "tech", "urls", "js", "wayback"}

    db = get_db(db_path)
    repo = ReconRepository(db)
    if not domain:
        raise ValueError("run_full_recon needs the root domain to recon (never guess it from the workspace name)")

    summary = {
        "subdomains": 0, "ports": 0, "technologies": 0, "urls": 0, "js_secrets": 0, "wayback_urls": 0
    }

    # 1. Subdomain enum
    if "subdomains" in steps:
        subs = await run_subdomain_enum(target.id, domain, passive_only=passive_only)
        for s in subs:
            repo.upsert_subdomain(s)
        summary["subdomains"] = len(subs)
        success(f"Subdomains: {len(subs)} discovered")

    # 2. Port scanning alive subdomains
    if "ports" in steps:
        alive_subs = repo.subdomains_for(target.id)
        alive_hosts = [s["hostname"] for s in alive_subs if s.get("is_alive")][:10]
        all_ports = []
        scope = guard.policy().scope
        to_scan = []
        for host in alive_hosts:
            if not (scope.allows(f"https://{host}/") and scope.allows(f"http://{host}/")):
                warn(f"Skipping port scan of {host}: not fully in scope")
                continue
            if guard.policy().dry_run:
                info(f"[dry-run] would port-scan {host}")
                continue
            to_scan.append(host)
        # Hosts are scanned side by side; the rate limit is shared between them.
        for ports in (await scan_many(target.id, to_scan)).values():
            all_ports.extend(ports)
            for p in ports:
                repo.upsert_port(p)
        summary["ports"] = len(all_ports)
        if all_ports:
            success(f"Ports: {len(all_ports)} open across {len(alive_hosts)} hosts")

    # 3. Technology fingerprinting
    if "tech" in steps:
        alive_subs = repo.subdomains_for(target.id)
        alive_hosts = [s["hostname"] for s in alive_subs if s.get("is_alive")]
        all_techs = []
        async with guard.client(timeout=15, auth=auth) as http:
            for host in alive_hosts[:20]:
                for scheme in ("https", "http"):
                    techs = await fingerprint_url(target.id, f"{scheme}://{host}", client=http)
                    if techs:
                        for t in techs:
                            repo.upsert_tech(t)
                        all_techs.extend(techs)
                        break
        summary["technologies"] = len(all_techs)
        if all_techs:
            success(f"Technologies: {len(all_techs)} fingerprinted")

    # 4. URL crawling
    if "urls" in steps:
        urls = []
        for scheme in ("https", "http"):  # fall back to plain http when https isn't served
            urls = await crawl(target.id, f"{scheme}://{domain}", depth=3, scope_patterns=scope_patterns, auth=auth)
            if any(u.status_code for u in urls):
                break
        for u in urls:
            repo.upsert_url(u)
        summary["urls"] = len(urls)
        success(f"URLs: {len(urls)} discovered")

    # 5. Wayback Machine URL harvesting
    if "wayback" in steps:
        wb_urls = await fetch_wayback_urls(target.id, domain, include_subdomains=True)
        for u in wb_urls:
            repo.upsert_url(u)
        summary["wayback_urls"] = len(wb_urls)
        if wb_urls:
            success(f"Wayback Machine: {len(wb_urls)} historical URLs")

    # 6. JS analysis
    if "js" in steps:
        all_secrets = []
        alive_subs = repo.subdomains_for(target.id)
        alive_hosts = [s["hostname"] for s in alive_subs if s.get("is_alive")][:10]
        async with guard.client(timeout=20, auth=auth) as http:
            for host in alive_hosts:
                secrets = []
                for scheme in ("https", "http"):
                    secrets = await analyze_page_js(target.id, f"{scheme}://{host}", client=http)
                    if secrets:
                        break
                for s in secrets:
                    repo.upsert_js_secret(s)
                all_secrets.extend(secrets)
        summary["js_secrets"] = len(all_secrets)
        if all_secrets:
            success(f"JS secrets/endpoints: {len(all_secrets)} found")

    return summary

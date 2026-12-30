"""mewtwo hunt — vulnerability hunting commands."""

from __future__ import annotations

import asyncio

import click
from rich.table import Table

from ... import config
from ...db import get_db
from ...utils.console import console, error, info
from .checks import ALL_CHECKS


def _get_workspace_and_db():
    ws = config.require_active_workspace()
    db = get_db(config.db_path(ws))
    targets = list(db["targets"].rows)
    if not targets:
        error("No target in workspace.")
        raise SystemExit(1)
    return ws, db, targets[0]


@click.group("hunt")
def hunt_group():
    """Vulnerability hunting — automated checks against attack vectors."""


@hunt_group.command("run")
@click.option("--category", help="Filter by vector category")
@click.option("--vector-id", help="Hunt a specific vector by ID prefix")
@click.option("--checks", "check_names", help="Comma-separated check names to run")
@click.option("--no-ai", is_flag=True, help="Disable AI triage")
def run_hunt_cmd(category, vector_id, check_names, no_ai):
    """Hunt all unchecked attack vectors."""
    from .runner import run_hunt

    ws, db, target_row = _get_workspace_and_db()

    checks_list = [c.strip() for c in check_names.split(",")] if check_names else None

    findings = asyncio.run(run_hunt(
        target_id=target_row["id"],
        db_path=config.db_path(ws),
        evidence_dir=config.evidence_dir(ws),
        category_filter=category,
        vector_id=vector_id,
        check_names=checks_list,
        use_ai=not no_ai,
    ))

    if findings:
        t = Table("Severity", "Title", "URL", "Status")
        for f in findings:
            t.add_row(
                f.severity.value,
                f.title[:50],
                f.url[:50],
                f.status.value,
            )
        console.print(t)


@hunt_group.command("explore")
@click.option("--vector-id", help="Explore a specific vector by ID prefix")
@click.option("--max-vectors", default=20, show_default=True, help="Most vectors to explore")
@click.option("--max-tests", default=4, show_default=True, help="Most AI tests per vector")
@click.option("--as", "as_session", default="",
              help="Test while logged in as this auth profile (mewtwo auth profile ...).")
@click.option("--swap-with", "swap_with", multiple=True,
              help="Also run the cross-account id-swap probe (BOLA/IDOR): this account plus --as "
                   "try to read each other's registered objects (mewtwo authz object add). Repeatable.")
def explore_cmd(vector_id, max_vectors, max_tests, as_session, swap_with):
    """AI test mode: the model proposes payloads from its own knowledge; Mewtwo tests each one.

    Every request still goes through the scope guard, and destructive payloads are dropped before
    they are sent. Needs the AI (ANTHROPIC_API_KEY); honours the global --dry-run.
    With --as <profile>, requests carry an authenticated session so vectors behind the login can be
    exercised (host-bound credentials, still scope-checked). With --swap-with <profile> (and --as),
    an authorization objective in the plan is worked by the read-only id-swap probe across those
    accounts; with no plan, a flat id-swap pass runs over the registered objects."""
    from .explore import run_explore
    from ...modules.ai.client import AIClient

    ws, db, target_row = _get_workspace_and_db()
    try:
        ai = AIClient()
    except RuntimeError as e:
        error(str(e))
        raise SystemExit(1)

    auth = None
    if as_session:
        from ...modules.auth.session import AuthError, load_auth
        try:
            auth = load_auth(db, target_row["id"], as_session)
        except AuthError as e:
            error(str(e))
            raise SystemExit(1)

    findings = asyncio.run(run_explore(
        target_id=target_row["id"],
        db_path=config.db_path(ws),
        ai=ai,
        evidence_dir=config.evidence_dir(ws),
        max_vectors=max_vectors,
        max_tests=max_tests,
        vector_id=vector_id,
        auth=auth,
        swap_accounts=([as_session] if as_session else []) + list(swap_with) or None,
    ))

    if findings:
        t = Table("Severity", "Title", "URL", "Status")
        for f in findings:
            t.add_row(f.severity.value, f.title[:50], f.url[:50], f.status.value)
        console.print(t)


@hunt_group.command("checks")
def list_checks():
    """List all available hunt checks."""
    t = Table("Name", "Vuln Class", "Description", "Categories")
    for check_cls in ALL_CHECKS:
        t.add_row(
            check_cls.name,
            check_cls.vuln_class,
            check_cls.description,
            ", ".join(check_cls.applicable_categories),
        )
    console.print(t)


@hunt_group.command("payload")
@click.argument("vuln_class")
@click.option("--ai", "use_ai", is_flag=True, help="Generate context-aware payloads with AI")
@click.option("--url", default="", help="Target URL for context")
@click.option("--param", default="", help="Target parameter for context")
def payload_cmd(vuln_class, use_ai, url, param):
    """Show or generate payloads for a vulnerability class."""
    from pathlib import Path

    payload_file = Path(__file__).parent / "payloads" / f"{vuln_class.lower()}.txt"
    if payload_file.exists():
        console.print(f"[info]Static payloads for {vuln_class}:[/info]")
        console.print(payload_file.read_text())

    if use_ai:
        ws = config.active_workspace()
        from ...modules.ai.client import AIClient
        try:
            client = AIClient()
            tech_stack: list[str] = []
            if ws:
                from ...storage.recon import ReconRepository
                db = get_db(config.db_path(ws))
                targets = list(db["targets"].rows)
                if targets:
                    techs = ReconRepository(db).techs_for(targets[0]["id"])
                    tech_stack = [t["name"] for t in techs]

            payloads = client.generate_payloads(vuln_class, url, param, tech_stack)
            console.print(f"\n[info]AI-generated payloads:[/info]")
            for p in payloads:
                console.print(f"  {p}")
        except Exception as e:
            error(f"AI payload generation failed: {e}")


@hunt_group.command("ask")
@click.argument("question", nargs=-1, required=True)
def ask_cmd(question):
    """Ask Claude a hunt-related question."""
    ws = config.active_workspace()
    from ...modules.ai.client import AIClient
    from rich.live import Live
    from rich.markdown import Markdown

    try:
        client = AIClient()
    except RuntimeError as e:
        error(str(e))
        raise SystemExit(1)

    workspace_ctx = client.workspace_context_snippet(
        config.db_path(ws) if ws else None
    )

    q = " ".join(question)
    console.print()
    with Live(console=console, refresh_per_second=15) as live:
        full = ""
        for chunk in client.ask(q, context=workspace_ctx, stream=True):
            full += chunk
            live.update(Markdown(full))
    console.print()

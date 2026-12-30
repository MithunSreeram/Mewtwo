"""mewtwo report — report generation commands."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import click
from rich.markdown import Markdown

from ... import config
from ...db import get_db
from ...storage.findings import FindingRepository
from ...utils.console import console, error, info, success


def _get_workspace_and_db():
    ws = config.require_active_workspace()
    db = get_db(config.db_path(ws))
    targets = list(db["targets"].rows)
    if not targets:
        error("No target in workspace.")
        raise SystemExit(1)
    return ws, db, targets[0]


@click.group("report")
def report_group():
    """Report generation — produce professional BB submission reports."""


@report_group.command("generate")
@click.option("--format", "fmt", type=click.Choice(["md", "html", "pdf", "all"]), default="all")
@click.option("--output", "-o", help="Output path (without extension)")
@click.option("--include", "include_status",
              type=click.Choice(["draft", "confirmed", "all"]), default="confirmed")
@click.option("--no-ai", is_flag=True)
def generate_cmd(fmt, output, include_status, no_ai):
    """Generate a full report from confirmed findings."""
    from .builder import build_report_context
    from .renderer import render_markdown, render_html

    ws, db, target_row = _get_workspace_and_db()

    if include_status == "all":
        statuses = ["draft", "confirmed", "reported", "accepted"]
    elif include_status == "draft":
        statuses = ["draft", "confirmed", "reported", "accepted"]
    else:
        statuses = ["confirmed", "reported", "accepted"]

    info("Building report context...")
    try:
        ctx = build_report_context(
            db_path=config.db_path(ws),
            include_statuses=statuses,
            use_ai=not no_ai,
        )
    except RuntimeError as e:
        error(str(e))
        raise SystemExit(1)

    if not ctx["findings"]:
        info("No findings match the filter. Try --include all.")
        return

    reports_dir = config.reports_dir(ws)
    slug = target_row["slug"]
    today = date.today().isoformat()
    base_name = output or str(reports_dir / f"{slug}_{today}")

    if fmt in ("md", "all"):
        md_path = Path(f"{base_name}.md")
        md_path.write_text(render_markdown(ctx))
        success(f"Markdown report: {md_path}")

    if fmt in ("html", "all"):
        html_path = Path(f"{base_name}.html")
        html_path.write_text(render_html(ctx))
        success(f"HTML report: {html_path}")

    if fmt in ("pdf", "all"):
        pdf_path = Path(f"{base_name}.pdf")
        try:
            from .renderer import render_pdf
            render_pdf(ctx, pdf_path)
            success(f"PDF report: {pdf_path}")
        except ImportError as e:
            from ...utils.console import warn
            warn(str(e))


@report_group.command("scan")
@click.option("--format", "fmt", type=click.Choice(["md", "html", "pdf", "all"]), default="md",
              show_default=True)
@click.option("--output", "-o", help="Output path (without extension)")
@click.option("--include", "include_status",
              type=click.Choice(["confirmed", "all"]), default="confirmed", show_default=True)
@click.option("--no-ai", is_flag=True, help="Skip AI write-ups; use whatever is already saved.")
def scan_cmd(fmt, output, include_status, no_ai):
    """One shareable write-up for the whole scan.

    Confirmed findings are grouped into unique bugs (the same issue across several endpoints becomes
    one section), ordered by triage priority, each with repro steps and a ready-to-run curl. When
    the findings triage module is present its clusters are used; otherwise findings are grouped by
    class and host. Writes files only — Mewtwo never submits for you.
    """
    from .builder import build_scan_report_context
    from .renderer import render_scan_html, render_scan_markdown

    ws, db, target_row = _get_workspace_and_db()
    statuses = (["draft", "confirmed", "reported", "accepted"] if include_status == "all"
                else ["confirmed", "reported", "accepted"])

    info("Building scan report...")
    try:
        ctx = build_scan_report_context(
            db_path=config.db_path(ws),
            include_statuses=statuses,
            use_ai=not no_ai,
        )
    except RuntimeError as e:
        error(str(e))
        raise SystemExit(1)

    if not ctx["clusters"]:
        info("No confirmed findings to report. Confirm findings first "
             "(mewtwo findings status <id> confirmed), or pass --include all.")
        return

    reports_dir = config.reports_dir(ws)
    slug = target_row["slug"]
    today = date.today().isoformat()
    base_name = output or str(reports_dir / f"{slug}_scan_{today}")

    if fmt in ("md", "all"):
        md_path = Path(f"{base_name}.md")
        md_path.write_text(render_scan_markdown(ctx))
        success(f"Markdown report: {md_path}")

    if fmt in ("html", "all"):
        html_path = Path(f"{base_name}.html")
        html_path.write_text(render_scan_html(ctx))
        success(f"HTML report: {html_path}")

    if fmt in ("pdf", "all"):
        try:
            from .renderer import render_pdf
            render_pdf(ctx, Path(f"{base_name}.pdf"), html=render_scan_html(ctx))
            success(f"PDF report: {base_name}.pdf")
        except ImportError as e:
            from ...utils.console import warn
            warn(str(e))

    info(f"{len(ctx['clusters'])} unique bug(s) from {ctx['findings_total']} finding(s).")


@report_group.command("pdf")
@click.option("--output", "-o", help="Output PDF path")
@click.option("--include", "include_status",
              type=click.Choice(["draft", "confirmed", "all"]), default="confirmed")
@click.option("--no-ai", is_flag=True)
def pdf_cmd(output, include_status, no_ai):
    """Generate a PDF report (requires: pip install 'mewtwo[pdf]')."""
    from .builder import build_report_context
    from .renderer import render_pdf
    from datetime import date

    ws, db, target_row = _get_workspace_and_db()

    if include_status == "all":
        statuses = ["draft", "confirmed", "reported", "accepted"]
    else:
        statuses = ["confirmed", "reported", "accepted"]

    info("Building report context...")
    try:
        ctx = build_report_context(
            db_path=config.db_path(ws),
            include_statuses=statuses,
            use_ai=not no_ai,
        )
    except RuntimeError as e:
        error(str(e))
        raise SystemExit(1)

    if not ctx["findings"]:
        info("No findings match the filter.")
        return

    slug = target_row["slug"]
    today = date.today().isoformat()
    pdf_path = Path(output) if output else (config.reports_dir(ws) / f"{slug}_{today}.pdf")

    try:
        render_pdf(ctx, pdf_path)
        success(f"PDF report: {pdf_path}")
    except ImportError as e:
        error(str(e))
        raise SystemExit(1)


@report_group.command("preview")
def preview_cmd():
    """Quick terminal preview of confirmed findings."""
    ws, db, target_row = _get_workspace_and_db()
    repo = FindingRepository(db)
    findings = repo.for_target(target_row["id"])

    if not findings:
        info("No findings to preview.")
        return

    lines = [f"# {target_row['name']} — Findings Preview\n"]
    for f in findings:
        sev = f.get("severity", "informational").upper()
        lines.append(f"## [{sev}] {f.get('title')}")
        lines.append(f"**URL:** `{f.get('url')}`")
        if f.get("description"):
            lines.append(f"\n{f['description'][:300]}...")
        lines.append("")

    console.print(Markdown("\n".join(lines)))


@report_group.command("export")
@click.argument("finding_id")
@click.option("--format", "fmt", type=click.Choice(["md", "html"]), default="md")
@click.option("--output", "-o")
def export_cmd(finding_id, fmt, output):
    """Export a single finding as a standalone report for submission."""
    from .builder import _deserialize_finding
    from .renderer import render_markdown, render_html
    from datetime import date

    ws, db, target_row = _get_workspace_and_db()

    rows = list(db["findings"].rows_where(
        "id LIKE ? AND target_id = ?", [f"{finding_id}%", target_row["id"]]
    ))
    if not rows:
        error(f"Finding not found: {finding_id}")
        raise SystemExit(1)

    repo = FindingRepository(db)
    f = _deserialize_finding(repo._row_to_dict(dict(rows[0])))

    class TargetStub:
        name = target_row["name"]
        platform = target_row.get("platform", "")
        program_url = target_row.get("program_url", "")

    ctx = {
        "target": TargetStub(),
        "findings": [f.model_dump(mode="json")],
        "executive_summary": f.impact or f.description or "",
        "report_date": date.today().isoformat(),
    }

    out_path = Path(output) if output else (
        config.reports_dir(ws) / f"finding_{f.id[:8]}_{date.today().isoformat()}.{fmt}"
    )

    if fmt == "md":
        out_path.write_text(render_markdown(ctx))
    else:
        out_path.write_text(render_html(ctx))

    success(f"Finding exported: {out_path}")


def _load_finding(db, target_row, finding_id):
    from .builder import _deserialize_finding

    rows = list(db["findings"].rows_where("id LIKE ? AND target_id = ?", [f"{finding_id}%", target_row["id"]]))
    if len(rows) != 1:
        error(f"{len(rows)} findings match {finding_id!r}")
        raise SystemExit(1)
    return _deserialize_finding(FindingRepository(db)._row_to_dict(dict(rows[0])))


def _print_checklist(items):
    for i in items:
        mark = "[green]✔[/green]" if i["ok"] else "[red]✘[/red]"
        console.print(f"  {mark} [bold]{i['item']}[/bold] — {i['detail']}")


PLATFORMS = click.Choice(["hackerone", "bugcrowd", "h1", "bc"])


@report_group.command("draft")
@click.argument("finding_id")
@click.option("--platform", "-p", type=PLATFORMS, required=True)
@click.option("--keep-auth", is_flag=True, help="Keep real cookies/tokens in the curl (default: placeholders).")
@click.option("--output", "-o")
def draft_cmd(finding_id, platform, keep_auth, output):
    """Draft a platform-style report from saved evidence (with a curl repro). Writes a .md file; submits nothing."""
    from . import studio

    ws, db, target_row = _get_workspace_and_db()
    f = _load_finding(db, target_row, finding_id)
    text = studio.draft(f, platform, target_row["name"], keep_auth)
    out = Path(output) if output else config.reports_dir(ws) / f"{platform}_{f.id[:8]}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    success(f"Draft written: {out}")
    console.print("\nPre-submit checklist:")
    _print_checklist(studio.checklist(db, f))


@report_group.command("impact")
@click.argument("finding_id")
@click.argument("text")
def impact_cmd(finding_id, text):
    """Set the impact paragraph (who is affected, what an attacker gains, preconditions)."""
    ws, db, target_row = _get_workspace_and_db()
    f = _load_finding(db, target_row, finding_id)
    FindingRepository(db).update_fields(f.id, impact=text.strip())
    success("Impact saved.")


@report_group.command("check")
@click.argument("finding_id")
@click.argument("item", type=click.Choice(["dup_searched", "verified_by_hand"]))
@click.option("--note", default="", help="e.g. 'searched hacktivity + disclosed reports for orders IDOR'")
@click.option("--undo", is_flag=True)
def check_cmd(finding_id, item, note, undo):
    """Tick (or --undo) a manual checklist item."""
    from . import studio

    ws, db, target_row = _get_workspace_and_db()
    f = _load_finding(db, target_row, finding_id)
    if undo:
        studio.untick(db, f.id, item)
    else:
        studio.tick(db, f.id, item, note)
    _print_checklist(studio.checklist(db, f))


@report_group.command("checklist")
@click.argument("finding_id")
def checklist_cmd(finding_id):
    """Show the pre-submit checklist for a finding."""
    from . import studio

    ws, db, target_row = _get_workspace_and_db()
    f = _load_finding(db, target_row, finding_id)
    items = studio.checklist(db, f)
    _print_checklist(items)
    if not studio.ready(items):
        raise SystemExit(1)
    success("Ready to submit.")


@report_group.command("submit")
@click.argument("finding_id")
@click.option("--platform", "-p", type=PLATFORMS, required=True)
@click.option("--mark-reported", is_flag=True, help="After you pasted it into the platform, mark it reported.")
def submit_cmd(finding_id, platform, mark_reported):
    """Manual submit: checks everything, then prints the final report for YOU to paste. Mewtwo never auto-submits."""
    from . import studio

    ws, db, target_row = _get_workspace_and_db()
    f = _load_finding(db, target_row, finding_id)
    items = studio.checklist(db, f)
    if not studio.ready(items):
        error("Not ready to submit. Fix these first:")
        _print_checklist([i for i in items if not i["ok"]])
        raise SystemExit(1)
    text = studio.draft(f, platform, target_row["name"])
    out = config.reports_dir(ws) / f"{platform}_{f.id[:8]}_final.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    console.print(text)
    success(f"Checklist green. Final report: {out}")
    if target_row.get("program_url"):
        info(f"Paste it into the submission form: {target_row['program_url']}")
    if mark_reported:
        FindingRepository(db).update_status(f.id, "reported")
        success("Marked as reported.")
    else:
        info("After submitting, run again with --mark-reported.")

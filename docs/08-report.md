# Mewtwo — Report Module

The report module lives in `mewtwo/modules/report/`. It reads findings from the
DB, optionally enriches them with AI, and renders to Markdown, HTML, or PDF.
It also handles platform submission to HackerOne and Bugcrowd.

---

## renderer.py — Jinja2 + WeasyPrint

### Template resolution

```python
def _resolve_template(name: str) -> tuple[Environment, str]:
    user_dir = _user_templates_dir()        # ~/.mewtwo/templates/
    if (user_dir / name).exists():
        return _get_env(user_dir), name     # user override wins
    return _get_env(_bundled_templates_dir()), name  # fall back to bundled
```

Mewtwo ships default templates. If you put a `report.html.j2` in
`~/.mewtwo/templates/`, that file takes precedence. This lets you customise the
report layout per engagement without touching the package source.

`_bundled_templates_dir()` is `Path(__file__).parent / "templates"` — always
points to the templates next to `renderer.py`, regardless of where the command
is run from.

### HTML rendering

```python
def _get_env(template_dir: Path) -> Environment:
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html"]),
    )
```

`autoescape=select_autoescape(["html"])` turns on HTML escaping automatically for
`.html` template files. Finding titles and descriptions could contain `<script>`
tags (they came from XSS testing), so autoescaping is not optional.

### PDF rendering

```python
def render_pdf(context: dict, output_path: Path) -> Path:
    try:
        from weasyprint import HTML, CSS
    except ImportError:
        raise ImportError("pip install 'mewtwo[pdf]'...")

    html_content = render_html(context)

    print_css = CSS(string="""
        @page { margin: 2cm; size: A4; }
        body { font-family: 'DejaVu Sans'; font-size: 11pt; }
        .finding-card { page-break-inside: avoid; border: 1px solid #ddd; }
        h1, h2, h3 { page-break-after: avoid; }
        .severity-critical { color: #c0392b; }
        .severity-high     { color: #e67e22; }
    """)

    HTML(string=html_content).write_pdf(
        str(output_path),
        stylesheets=[print_css],
        presentational_hints=True,
    )
```

`render_pdf` first renders the full HTML string, then converts it. The `print_css`
applies on top of the existing HTML template styles:

- `page-break-inside: avoid` on `.finding-card` keeps each finding on one page
- `page-break-after: avoid` on headings prevents orphan headers
- `presentational_hints=True` tells WeasyPrint to honour HTML `width`, `height`,
  and `align` attributes — needed for tables with explicit widths

WeasyPrint needs system libraries (`libpango-1.0-0`) — that's why it's an optional
dependency in `pyproject.toml` under `[pdf]`.

---

## builder.py — Report Context Assembly

The builder reads all findings for a target, groups them by severity, calls AI
for the executive summary (optional), and returns the template context dict.

```python
def build_report_context(target, findings, ai_summary=None) -> dict:
    severity_order = ["critical", "high", "medium", "low", "informational"]
    grouped = {s: [] for s in severity_order}
    for f in findings:
        grouped[f.get("severity", "informational")].append(f)

    stats = {
        "total": len(findings),
        "critical": len(grouped["critical"]),
        "high": len(grouped["high"]),
        ...
    }

    return {
        "target": target,
        "findings": findings,
        "findings_by_severity": grouped,
        "stats": stats,
        "generated_at": datetime.utcnow().isoformat(),
        "executive_summary": ai_summary or "",
    }
```

The `findings_by_severity` dict is pre-grouped so the Jinja2 template can iterate
severity buckets without calling `filter()` inside the template.

---

## studio.py — Report Studio (v1.0)

Mewtwo never submits a report for you. Platform API auto-submit (the old `submit.py`) was removed in v1: a bad
automated report costs reputation, and the hunter should read every word before it goes out.

- `draft(finding, platform)` builds a HackerOne-style (Summary / Steps To Reproduce / Impact) or Bugcrowd-style
  (VRT hint / Description / PoC / Impact) report from the saved evidence. The last saved request becomes a ready-to-run
  `curl`; cookies and tokens become placeholders like `<COOKIE_OF_TEST_ACCOUNT>` unless `--keep-auth`.
- `reproduce(db, finding)` replays the saved request through the scope guard (scope, rate limit, program headers,
  request log, dry-run) and compares the result with the saved response: same status, same `Location` for redirects,
  body at least 90% similar otherwise. Every run is stored in `repro_runs`.
- `checklist(db, finding)` must be all green before `report submit` prints the final text:

| Item | How it's checked |
|---|---|
| `in_scope` | scope guard allows the finding URL (re-checked every time) |
| `eligible` | vuln class/title not in `program set --exclude-vuln` |
| `reproduced_twice` | at least 2 successful `findings reproduce` runs, and the latest one succeeded |
| `confirmed` | finding status is `confirmed` (you looked at it) |
| `impact_written` | an impact paragraph of 40+ characters (`report impact`) |
| `dup_searched` | manual tick: `report check ID dup_searched --note "..."` |
| `verified_by_hand` | manual tick: you reproduced it in a browser/Burp and understand the root cause |

## report/cli.py — Report Commands

### `mewtwo report generate`

```python
@report_group.command("generate")
@click.option("--format", "fmt", type=click.Choice(["markdown","html","pdf"]), default="markdown")
@click.option("--ai-summary", is_flag=True)
@click.option("--output", type=click.Path())
def generate_cmd(fmt, ai_summary, output):
    findings = repo.for_target(target_row["id"])
    confirmed = [f for f in findings if f.get("status") in ("confirmed","draft")]

    summary = None
    if ai_summary:
        client = AIClient()
        summary = client.write_executive_summary(target_row["name"], confirmed)

    context = builder.build_report_context(target_row, confirmed, summary)

    if fmt == "markdown":
        content = renderer.render_markdown(context)
        path = ws / "reports" / f"report_{ts}.md"
        path.write_text(content)
    elif fmt == "html":
        content = renderer.render_html(context)
        path = ws / "reports" / f"report_{ts}.html"
        path.write_text(content)
    elif fmt == "pdf":
        path = ws / "reports" / f"report_{ts}.pdf"
        renderer.render_pdf(context, path)
```

Only `confirmed` and `draft` findings go into the report — hunt-discovered findings
in `DRAFT` status are included so you can generate a draft report mid-engagement.

### `mewtwo report draft / impact / check / checklist / submit`

```bash
mewtwo findings reproduce 3f2a --times 2           # through the guard; stored as evidence of reproducibility
mewtwo findings status 3f2a confirmed
mewtwo report impact 3f2a "Any logged-in user can read every other customer's orders and addresses."
mewtwo report check 3f2a dup_searched --note "hacktivity + disclosed reports: nothing for /api/orders"
mewtwo report check 3f2a verified_by_hand
mewtwo report draft 3f2a --platform hackerone       # .md in the workspace reports/ dir
mewtwo report checklist 3f2a                        # exit 1 until all green
mewtwo report submit 3f2a --platform hackerone      # prints the final text for you to paste; never calls an API
mewtwo report submit 3f2a --platform hackerone --mark-reported   # after you pasted it
```

## The Blank Page Bug

If `mewtwo report generate --format html` produces a blank page in the browser,
the likely cause is the Jinja2 template referencing a CSS or JS file via a relative
path that doesn't resolve when you open the file directly.

Check the template: if it has `<link rel="stylesheet" href="style.css">` and
`style.css` is not embedded or served from a local server, the browser loads
nothing. The fix is either to embed styles inline in the template or open the
report through a local server (`python -m http.server 8000` in the reports dir).

---

## clusters.py — the scan report's triage seam

`mewtwo report scan` produces one shareable write-up for the whole engagement, where each section is a
**unique bug** rather than one finding row. `clusters.py` turns the flat list of confirmed findings into
ordered `FindingCluster`s and is the single seam the report reads grouping from:

1. a `finding_clusters` table (written by the findings dedup/triage module) —
   columns `cluster_id, finding_id, is_primary?, rank?, confidence?`, lower `rank` sorts first;
2. a `cluster_id` column on `findings` (optional `triage_rank`, `triage_confidence`);
3. fallback when neither is present: group by `(vuln_class, host)`, ordered by severity.

This is why the report can be built and tested before the triage module lands, and picks up real
clusters automatically once it does. The module is read-only — it never writes to the DB, and it makes
no scope or submission decision. The cluster's `severity` is the most severe of its members; the
representative (`primary`) is the member with a replayable request, so the PoC curl is always buildable.

## builder.py — `build_scan_report_context`

Mirrors `build_report_context`, but returns `clusters` (via `clusters.load_clusters`) instead of a flat
`findings` list, and attaches to each cluster a `poc_curl` + `response_excerpt` built from the
representative finding's saved evidence with `studio.evidence_pair` / `studio.curl_command`. Session
values are masked (`keep_auth=False`), so a shared report never carries a test account's secrets. AI
enrichment and the executive summary are the shared `enrich_findings` / `build_executive_summary`
helpers, so a second report over the same findings pays nothing.

## report/cli.py — `mewtwo report scan`

```bash
mewtwo report scan                   # md (default), confirmed/reported/accepted findings
mewtwo report scan --format all      # md + html + pdf
mewtwo report scan --include all     # include drafts
mewtwo report scan -o ~/reports/acme
```

Renders `report.scan.md.j2` / `report.scan.html.j2` (and PDF from the scan HTML). Writes files only;
submits nothing. A full walkthrough from install to report is in `docs/REPORTING.md`.

# Run guide: from a scan to a shareable report

This is the short path from "I want to test a target" to "I have a write-up I can paste into a
program". Mewtwo never submits for you — every report is a file you read and send yourself.

## 1. Install

```bash
pipx install "git+https://github.com/MithunSreeram/Mewtwo.git"
```

(or `pip install --user "git+https://github.com/MithunSreeram/Mewtwo.git"`). Then set your API key if
you want the AI write-ups — the tool works without one:

```bash
export ANTHROPIC_API_KEY=sk-ant-...     # optional
mewtwo --version
```

## 2. Create a workspace and set scope

Scope is enforced in code on every request, so set it before you scan:

```bash
mewtwo init "Acme" --platform hackerone --program-url https://hackerone.com/acme -d acme.com
mewtwo scope add "*.acme.com" --type in
mewtwo scope add "admin.acme.com" --type out      # out-of-scope rules always win
mewtwo program set --rate 3 --header "X-Bug-Bounty: yourhandle"
```

## 3. Scan

```bash
mewtwo recon run -d acme.com     # subdomains, live hosts, URLs, tech, JS secrets, ports
mewtwo surface map               # turn recon into attack vectors
mewtwo hunt run                  # run the checks (add --no-ai for rule-based only)
mewtwo findings list             # see what came out
```

## 4. Confirm what's real

A report is only as good as what you confirm. Reproduce a finding through the scope guard and mark the
ones you believe:

```bash
mewtwo findings reproduce <id> --times 2
mewtwo findings status <id> confirmed
```

Only `confirmed` (and `reported` / `accepted`) findings go into the scan report by default.

## 5. The scan report — one write-up for the whole engagement

```bash
mewtwo report scan                   # Markdown, confirmed findings (the default)
mewtwo report scan --format all      # md + html + pdf (pdf needs mewtwo[pdf])
mewtwo report scan --include all     # include drafts too, for a mid-engagement snapshot
mewtwo report scan -o ~/reports/acme
```

What you get, in one file:

- **Unique bugs, not raw rows.** The same issue seen on several endpoints is one section that lists
  every affected location. Sections are ordered by triage priority (severity first until the triage
  module provides a rank).
- **A ready-to-run `curl` PoC** per bug, built from the saved request. Session cookies and tokens are
  shown as placeholders (`<COOKIE_OF_TEST_ACCOUNT>`), so the file is safe to share as-is.
- An executive summary, a severity breakdown, and per-bug impact and remediation.

Files land in `~/.mewtwo/workspaces/<slug>/reports/` unless you pass `-o`.

## 6. Submitting a single finding

When you're ready to send one bug to a program, the studio gives you a platform-shaped draft plus a
pre-submit checklist that must be green first (see [`docs/08-report.md`](08-report.md)):

```bash
mewtwo report impact <id> "Any logged-in user can read every other customer's orders."
mewtwo report check <id> dup_searched --note "hacktivity + disclosed reports: nothing for /api/orders"
mewtwo report check <id> verified_by_hand
mewtwo report draft <id> --platform hackerone      # or bugcrowd
mewtwo report submit <id> --platform hackerone     # prints the final text for YOU to paste
```

## Where the clusters come from

`report scan` doesn't do its own grouping — it calls the findings dedup/triage module
(`mewtwo/modules/findings/triage.py`, `cluster_findings`), the same layer behind `mewtwo findings triage`
and `mewtwo findings dedup`. That module folds near-duplicate findings (the same bug across id-templated
sibling endpoints, paginated URLs or query-value variants) into one impact-ranked cluster. The report
presents those clusters in that order; within each one it leads with the member that has a replayable
request, so the curl PoC works.

So the two compose: run `mewtwo findings dedup --apply` to collapse near-duplicate drafts at the findings
level if you like, then `report scan` groups whatever is confirmed. The report never writes to the
database and makes no scope or sending decision of its own; if the triage module is ever unavailable it
falls back to one cluster per finding.

<h1 align="center">Mewtwo</h1>

<p align="center"><b>A scope-guarded bug bounty sidekick.</b><br>
Maps your target as an attack graph, replays your traffic as other accounts to catch IDOR / broken access control,
and tells you what to test next. You stay in control: it never sends a request outside scope and never submits for you.</p>

<p align="center">
  <img alt="python" src="https://img.shields.io/badge/python-3.10%2B-b388ff">
  <img alt="tests" src="https://github.com/MithunSreeram/Mewtwo/actions/workflows/tests.yml/badge.svg">
  <img alt="version" src="https://img.shields.io/badge/version-1.4.0-ff4fd8">
</p>

<p align="center"><img src="docs/assets/demo.gif" alt="Mewtwo finding that bob can read alice's orders" width="900"></p>

<p align="center"><sub>Real run against the bundled vulnerable lab: import alice's browsing, replay it as bob,
and the attack graph ranks <i>"bob reads alice's data on GET /api/orders"</i> first.</sub></p>

## Why Mewtwo

Most tools are scanners: they spray payloads and hand you noise. Mewtwo is built around how hunters actually find
paid bugs, and around not getting banned from programs while doing it.

| | Mewtwo |
|---|---|
| **Autonomous mode** | `mewtwo auto` plans and drives the phases itself — recon → surface → authz → hunt → ranked chains — inside the scope guard, with three safety levels (`observe`/`safe`/`active`), a request/time budget, and a checkpoint before anything that sends traffic. It never submits. |
| **Authorization matrix** | Import your own HAR / Burp traffic, add test accounts, `mewtwo authz run` replays every request as each identity and flags identical responses. Access-control bugs are where the money is. |
| **Cross-account id-swap** | `mewtwo authz idswap` logs in as two test accounts and has each try to read the *other's* objects — if account A gets account B's record, that's broken object-level authorization (BOLA/IDOR). Read-only (safe GETs only), scope-guarded, and it drives an authorization objective in the plan. |
| **Attack graph** | Hosts, endpoints, params, identities, leaked-key *types*, findings and ideas in one graph. `mewtwo graph chains` ranks chains like *XSS → act as the victim*, *SSRF → internal ports*, *same IDOR pattern elsewhere*. Export to Neo4j or Graphviz. |
| **Scope guard** | Every request goes through one guard: out-of-scope always wins, program rate limits and headers applied, every request logged, `--dry-run` everywhere. |
| **Recon that diffs** | `mewtwo recon diff` shows what is new since your last run: new hosts, endpoints and params are where fresh bugs live. |
| **Report studio** | Reproduce twice through the guard, pre-submit checklist, HackerOne / Bugcrowd draft with a curl repro. No auto-submit, ever. |

**How it compares:** Burp is where you work by hand, nuclei runs templates at scale, autonomous agents try to hack on
their own. Mewtwo sits next to you: it remembers everything about the target and points at the next thing worth your time.

### Works with or without an AI key

The whole toolkit — recon, app model, authorization matrix, scope guard, attack graph, report studio — runs with **no
API key at all**. The attack graph's chain ranking is rule-based. Add an Anthropic key and you unlock the AI extras:
`mewtwo ideas suggest` and AI narration/re-ranking inside `mewtwo auto`. No key? `auto` still runs, rule-based — the AI
agent is a trial add-on, the hunting tool is never gated behind a subscription.

When you do use a key, Mewtwo runs a **cost cascade**: judgment work (ideas, report summary, recon/surface analysis,
attack chains, payloads) uses Sonnet (`MEWTWO_MODEL`, default `claude-sonnet-5-5`), while bulk mechanical calls (hunt
triage, finding write-ups) use Haiku (`MEWTWO_FAST_MODEL`, default `claude-haiku-5-5`). Each task also has its own
**effort level** — low for triage, write-ups and the summary, higher for chains and ideas — set with
`MEWTWO_EFFORT_<TASK>`. If Haiku declines a request, it is retried once on Sonnet, so a declined triage never drops
a real finding. AI calls with no data to work on are skipped, report write-ups and the summary are saved and reused, and
JS secrets are masked before they go into a prompt. Every call's tokens and estimated cost are logged
per workspace — run **`mewtwo ai usage`** to see exactly what you've spent.

## Quickstart (2 minutes, local lab, no target needed)

```bash
git clone https://github.com/MithunSreeram/Mewtwo.git && cd Mewtwo
pip install -e ".[dev]"
pytest -q            # all tests run against a vulnerable lab on 127.0.0.1
mewtwo               # start screen
mewtwo auto --help   # autonomous mode (runs rule-based even without an AI key)
```

---

## Requirements

- Python 3.10+
- An [Anthropic API key](https://console.anthropic.com/) (for AI features)
- Optional tools for active recon: `subfinder`, and for port scans either Mewtwo's own scanner (below) or `nmap`
- Optional, for speed: a Rust toolchain ([rustup](https://rustup.rs)) to build the Rust parts below

---

## Installation

### One line

```bash
pipx install "git+https://github.com/MithunSreeram/Mewtwo.git"
```

That puts the `mewtwo` command on your PATH in its own isolated environment (install pipx first with
`python3 -m pip install --user pipx && python3 -m pipx ensurepath`). For the web dashboard and the TUI too:

```bash
pipx install "mewtwo[web,tui] @ git+https://github.com/MithunSreeram/Mewtwo.git"
```

No pipx? `pip install --user "git+https://github.com/MithunSreeram/Mewtwo.git"` works the same way. The Rust
speedups and PDF export are optional and covered below; the CLI, scan and reports work without them.

### From a clone (for development)

```bash
git clone https://github.com/MithunSreeram/Mewtwo.git
cd Mewtwo
pip install -e .
```

Copy the environment template and add your API key:

```bash
cp .env.example .env
# Edit .env and set ANTHROPIC_API_KEY=sk-ant-...
```

Verify the install:

```bash
mewtwo --version
```

### Windows: one script

`scripts/install-windows.ps1` checks the prerequisites (and prints the `winget` command for any
that are missing, for you to run), clones Mewtwo, makes a `.venv`, installs everything, builds
the Rust parts, runs the tests and a smoke test against the local lab. It needs no admin rights
and changes no system settings:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
```

Mewtwo also works on Windows without Developer Mode: where symlinks aren't allowed, the active
workspace is kept in a small `current` file instead.

### Optional: the Rust parts

Mewtwo runs the same without these; each one has a Python fallback that is used when it isn't
installed (or when `MEWTWO_NO_RUST=1` is set).

```bash
pip install ./rust/fast                  # mewtwo_fast: JS/HTML content scan and the scope matcher in Rust
cargo install --path rust/portscan       # mewtwo-portscan: rate-limited port scanner, used instead of nmap
```

Without a Rust toolchain: once a release is published, its page has a `mewtwo_fast` wheel and a
`mewtwo-portscan` binary for Linux, macOS and Windows, with SHA-256 checksums (built by
`.github/workflows/release.yml`). `pip install` the wheel, and put the binary on `PATH` or in your
venv's `bin`/`Scripts` folder.

- **`mewtwo_fast`** runs the JS secret and endpoint scan and the crawler's link and form extraction in
  Rust (much faster on big bundles, and hostile JavaScript can't stall it), and compiles the scope rules
  once. Tests compare it with the Python code on thousands of random inputs and fail on any difference.
- **`mewtwo-portscan`** is a TCP connect scanner. Unlike nmap it keeps to the program's rate limit, and
  every connection attempt is written to `requests.jsonl` as it happens. It names SSH, SMTP, FTP, POP3,
  IMAP and VNC services (with versions) from the greeting they send, but doesn't probe like nmap's
  `-sV`; set `MEWTWO_PORTSCANNER=nmap` to use nmap instead.

---

## Workflow

```
mewtwo init <target>      →  Create workspace
mewtwo scope add          →  Define in-scope domains
mewtwo recon run          →  Enumerate attack surface
mewtwo surface map        →  Map attack vectors
mewtwo hunt run           →  Hunt for vulnerabilities
mewtwo app import x.har   →  Import your own browsing (HAR / Burp XML)
mewtwo authz run          →  Replay as other test accounts (IDOR / BAC matrix)
mewtwo recon diff         →  What's new since the last run
mewtwo ideas suggest      →  AI analyst: ranked hypotheses from stored data
mewtwo graph chains       →  Attack graph: ranked chains (BOLA, leaked keys, XSS/SSRF pivots)
mewtwo graph export       →  Neo4j (cypher) / Graphviz (dot) / JSON, secret values never included
mewtwo auto               →  Autonomous: plan + drive phases inside the guard (observe/safe/active)
mewtwo findings reproduce →  Replay saved evidence through the scope guard
mewtwo report draft       →  Platform-style draft with curl repro
mewtwo report submit      →  Checklist gate, then YOU paste it (no auto-submit)
```

---

## Step-by-Step Usage

### 1. Create a Workspace

```bash
mewtwo init "HackerOne Example" --platform hackerone --program-url https://hackerone.com/example --domain example.com
```

This creates `~/.mewtwo/workspaces/hackerone-example/` with a local SQLite database and sets it as the active workspace.

Switch between workspaces at any time:

```bash
mewtwo use hackerone-example
mewtwo list          # see all workspaces
mewtwo status        # summary of current workspace progress
```

---

### 2. Define Scope

```bash
# Add in-scope patterns
mewtwo scope add '*.example.com' --type in
mewtwo scope add 'api.example.com' --type in

# Mark out-of-scope
mewtwo scope add 'staging.example.com' --type out

# List scope
mewtwo scope list
```

---

### 3. Recon

Run passive + active subdomain enumeration, probe alive hosts, fingerprint technologies, crawl URLs, and extract JS secrets:

```bash
# Full recon pipeline
mewtwo recon run -d example.com

# Passive only (no active probing)
mewtwo recon run -d example.com --passive-only

# Individual steps
mewtwo recon subdomains -d example.com
mewtwo recon crawl -u https://example.com
mewtwo recon tech -u https://example.com
mewtwo recon ports -d example.com
```

View results:

```bash
mewtwo recon subdomains --list
mewtwo recon urls --list
```

---

### 4. Attack Surface Mapping

Map recon data into categorised attack vectors (authentication, injection, SSRF, IDOR, etc.):

```bash
mewtwo surface map

# AI-assisted expansion — Claude analyses recon and suggests additional vectors
mewtwo surface map --ai

# List all mapped vectors
mewtwo surface list

# Filter by category
mewtwo surface list --category injection
```

---

### 5. Hunt

Run automated vulnerability checks against all unmapped attack vectors:

```bash
mewtwo hunt run

# Limit to specific vulnerability class
mewtwo hunt run --check xss
mewtwo hunt run --check sqli
mewtwo hunt run --check ssrf
mewtwo hunt run --check idor
mewtwo hunt run --check auth
mewtwo hunt run --check cors
mewtwo hunt run --check open_redirect
mewtwo hunt run --check info_disclosure

# AI triage — Claude reviews and scores each candidate finding
mewtwo hunt run --ai-triage
```

**Three modes.** `hunt run --no-ai` is rule-based: the built-in checks below, no API calls. `hunt run` adds
Claude triage and write-ups on top of those same checks. `hunt explore` is the AI test mode: Claude proposes
payloads from its own knowledge — including classes with no scripted check, such as server-side template
injection — and Mewtwo tests each one and checks a deterministic proof before triaging and saving it.

```bash
mewtwo hunt explore                 # AI proposes and Mewtwo tests payloads per parameter
mewtwo hunt explore --max-tests 3   # cap tests per vector (--max-vectors caps vectors, default 20)
mewtwo --dry-run hunt explore       # plan and show, send nothing
```

The same two guarantees as every other mode still hold, and Mewtwo enforces them, not the model: every request
goes through the scope guard (Claude picks a parameter and a value; Mewtwo builds the URL from the vector's own
host and path), and payloads are non-destructive proof-of-concept only — a denylist drops anything that would
destroy data or change the system before it is sent, and a timing probe is capped at 5 seconds. Planning runs on
Sonnet and triage on Haiku; nothing uses Opus. It needs an API key and costs more than `hunt run` (roughly one
Sonnet call per attack vector), so it is a separate, opt-in pass.

Checks built in:

| Check | What it tests |
|-------|--------------|
| `xss` | Reflected XSS via parameter fuzzing |
| `sqli` | Error-based and time-based SQLi |
| `ssrf` | Server-Side Request Forgery via common params |
| `idor` | Insecure Direct Object Reference patterns |
| `auth` | Missing auth, forced browsing, JWT issues |
| `cors` | Misconfigured CORS headers |
| `open_redirect` | Open redirect via redirect/url params |
| `info_disclosure` | Stack traces, debug pages, exposed secrets |

---

### Scanning behind a login

Most real bugs live behind authentication. An **auth profile** is the recipe for one test identity;
scans use it with `--as <name>`. Use only accounts you own, on a target in scope.

```bash
# A form login: capture the session cookie and (optionally) a token from the JSON response
mewtwo auth profile add alice \
  --login-url https://app.example.com/login \
  --username alice --password-env ALICE_PW \
  --token-json-path data.access_token

# A static bearer token, or HTTP basic
mewtwo auth profile add svc --kind token --token-env SVC_TOKEN --host api.example.com
mewtwo auth profile add b   --kind basic --username alice --password-env ALICE_PW --host app.example.com

# Check the login (honours --dry-run); optionally hand the live session to the authz matrix
mewtwo auth login alice
mewtwo auth login alice --save-authz

# Scan while logged in — crawl, map and test behind the login
mewtwo recon run -d app.example.com --as alice     # authenticated crawl
mewtwo surface map --as alice                      # map the authenticated surface too
mewtwo hunt explore --as alice                     # test vectors behind the login
```

The credentials are **host-bound** — a token for `app.example.com` is never sent to another host,
even one that is also in scope — and the login, any refresh, and the authenticated traffic all go
through the same scope guard as every other request. If the session expires mid-scan (a `401` by
default), Mewtwo refreshes it (a refresh endpoint, or by logging in again) and retries once. Add a
`--refresh-url` to the profile for token/session refresh; otherwise it re-logs in. Credentials live
only in the workspace DB (or an env var you name) and are never written to the request log.

### Cross-account id-swap (BOLA / IDOR)

The authorization *matrix* replays traffic you captured; the **id-swap probe** is active and
symmetric. Tell it which objects two (or more) test accounts each own, and it logs in as each account
and has every account try to read the *others'* objects — the classic "swap the id in the request"
test for broken object-level authorization.

```bash
# Register each account's own objects (the URL that returns them, object id and all)
mewtwo authz object add "https://app.example.com/api/orders?id=1" --owner alice --label "alice's order"
mewtwo authz object add "https://app.example.com/api/orders?id=2" --owner bob   --label "bob's order"
# ...or turn id-bearing captured traffic into objects, owned by the session that fetched them
mewtwo authz object discover

# Run the probe: each account tries to read the others' objects (needs the auth profiles above)
mewtwo authz idswap

# Or drive it from the plan: an authorization objective is worked by the id-swap probe
mewtwo hunt explore --as alice --swap-with bob
```

A reply that returns the owner's object (same status and data) is reported as a draft IDOR/BOLA
finding; a `401`/`403`/redirect/`404` is a proper denial, and an endpoint an anonymous request can
read is just public — neither is reported. The probe is **read-only**: it only ever sends safe
`GET`/`HEAD`/`OPTIONS` requests (an object registered with any other method is dropped), so another
account's data is *compared*, never changed. Every request goes through the scope guard, credentials
stay host-bound, and `--dry-run` sends nothing.

---

### 6. Manage Findings

```bash
# List all findings
mewtwo findings list

# Filter by severity
mewtwo findings list --severity critical
mewtwo findings list --severity high

# View a specific finding
mewtwo findings show <id>

# Add a finding manually
mewtwo findings add

# Edit finding details
mewtwo findings edit <id>

# Update status
mewtwo findings status <id> confirmed
mewtwo findings status <id> reported

# Calculate CVSS score interactively
mewtwo findings cvss <id>

# AI enrichment — Claude writes impact, reproduction steps, and remediation
mewtwo findings enrich <id>

# Triage — fold near-duplicate findings into impact-ranked clusters (read-only)
mewtwo findings triage
mewtwo findings triage --details           # list the affected endpoints per cluster

# Dedup — collapse near-duplicate *drafts* (same bug across /users/1, /users/2, …) into one
mewtwo findings dedup                       # preview
mewtwo findings dedup --apply               # mark the extras 'duplicate'; the representative is kept
```

Triage clusters are deterministic (no AI, no requests): a bug is folded only when another finding shares
its vuln class, host, id-templated URL and injected parameter, so id-only variants collapse while distinct
endpoints stay apart. `dedup --apply` only ever touches `draft` findings — a `confirmed`/`reported`/
`accepted` status a human set is never downgraded.

Severity levels: `critical` · `high` · `medium` · `low` · `informational`

Status flow: `draft` → `confirmed` → `reported` → `accepted` / `duplicate` / `informative` / `closed`

---

### 7. Generate Report

**One shareable write-up for the whole scan** — the usual last step. Confirmed findings are grouped
into unique bugs (the same issue across several endpoints becomes one section), ordered by triage
priority, each with reproduction steps and a ready-to-run `curl` PoC:

```bash
mewtwo report scan                       # Markdown (default), confirmed findings
mewtwo report scan --format html         # or html / pdf / all
mewtwo report scan --include all         # include drafts too, mid-engagement
mewtwo report scan -o ~/reports/acme     # writes acme.md
```

Session cookies/tokens in the curl become placeholders, so the report is safe to share as-is. Grouping and
ordering come from the findings dedup/triage module (`mewtwo findings triage`), so the same bug across
id-templated sibling endpoints folds into one section. See the full run guide in
[`docs/REPORTING.md`](docs/REPORTING.md).

Prefer a flat per-row report instead?

```bash
# Markdown report (default)
mewtwo report generate

# HTML report
mewtwo report generate --format html

# Include only confirmed/reported findings
mewtwo report generate --status confirmed --status reported

# AI-generated executive summary
mewtwo report generate --ai

# Specify output path
mewtwo report generate --output ~/reports/example-report.md
```

Reports are saved to `~/.mewtwo/workspaces/<slug>/reports/` by default.

#### Report studio (v1): one finding, one great report

```bash
mewtwo findings reproduce 3f2a --times 2
mewtwo findings status 3f2a confirmed
mewtwo report impact 3f2a "Any logged-in user can read every other customer's orders and addresses."
mewtwo report check 3f2a dup_searched --note "searched hacktivity + disclosed reports"
mewtwo report check 3f2a verified_by_hand
mewtwo report draft 3f2a --platform hackerone     # or bugcrowd
mewtwo report submit 3f2a --platform hackerone    # refuses until the checklist is green; prints text to paste
```

Mewtwo never submits to a platform API. Cookies/tokens in the curl repro become placeholders unless `--keep-auth`.
See `docs/08-report.md` for the checklist.

---

### 8. AI Assistant

Ask Claude anything about your current workspace:

```bash
mewtwo ai ask "What are the highest priority vectors I should focus on?"
mewtwo ai ask "Suggest payloads for the login endpoint"
mewtwo ai ask "Summarise all findings found so far"

# Stream the response
mewtwo ai ask "What attack chains could link these findings?" --stream
```

---

### 9. Web dashboard (localhost)

```bash
pip install -e ".[web]"
mewtwo serve                 # → opens http://127.0.0.1:8000/#token=… (a new token each run)
mewtwo --dry-run serve       # same, but jobs send nothing to the target
```

A dashboard bound to `127.0.0.1`: the engagement workflow, live stats, Subdomains, URLs, Tech, JS Secrets,
Attack Surface, Findings (filter, search, detail drawer), Scope (add, edit, paste a list, test a URL, import
from HackerOne or Bugcrowd), Program (workspace details, rate, headers, excluded vulnerability types) and a
Requests tab with the scope guard's log. Recon, surface map and hunt run as background jobs with live output.
Jobs use the same runners as the CLI, so every request goes through the scope guard below; the Program view
saves through the same code as `mewtwo program set`. The dashboard has no login, but every run makes a random token that the API and live log
require, so other programs and users on your machine can't drive it; open it from the link `mewtwo serve` prints
or opens. Keep the localhost bind and use an SSH tunnel to reach it from another machine (see `docs/deployment.md`). On Windows, `scripts/mewtwo-serve.bat` starts it from the
project's `.venv` without activating it.

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `ANTHROPIC_API_KEY` | Required for all AI features (the core toolkit runs without it) |
| `MEWTWO_MODEL` | Judgment-tier model: ideas, report summary, analysis, chains, payloads (default: `claude-sonnet-5-5`) |
| `MEWTWO_FAST_MODEL` | Bulk-tier model: hunt triage, write-ups (default: `claude-haiku-5-5`; set equal to `MEWTWO_MODEL` to disable the cascade) |
| `MEWTWO_EFFORT_<TASK>` | Effort for one AI task: `low`, `medium`, `high`, `xhigh` or `max`. Tasks and defaults: `HUNT_TRIAGE`, `FINDING_ENRICH`, `REPORT_SUMMARY` low; `RECON_ANALYSIS`, `SURFACE_EXPANSION`, `PAYLOADS`, `ASK` medium; `IDEAS`, `ATTACK_CHAINS` high |
| `MEWTWO_HOME` | Override workspace directory (default: `~/.mewtwo`) |
| `MEWTWO_NO_RUST` | Set to `1` to use the Python code even when `mewtwo_fast` is installed |
| `MEWTWO_PORTSCANNER` | Set to `nmap` to port-scan with nmap even when `mewtwo-portscan` is installed |
| `MEWTWO_PORTSCAN_BIN` | Path to the `mewtwo-portscan` binary when it isn't on `PATH` |

---

## Directory Structure

```
~/.mewtwo/
├── current -> workspaces/example-com/   # symlink to active workspace
└── workspaces/
    └── example-com/
        ├── mewtwo.db      # SQLite database
        ├── reports/       # Generated reports
        └── evidence/      # Screenshots, request/response dumps
```

---

## Project Layout

```
mewtwo/
├── cli.py                  # Root CLI + workspace commands
├── config.py               # Workspace paths and active workspace
├── db.py                   # SQLite schema
├── models/                 # Pydantic data models
├── storage/                # Repository pattern (DB access)
├── utils/                  # Console, HTTP, process helpers
├── web/                    # mewtwo serve: FastAPI dashboard + static UI
└── modules/
    ├── ai/                 # Anthropic SDK client + prompts + tools
    ├── recon/              # Subdomain enum, crawl, tech, ports, JS
    ├── surface/            # Attack surface mapping + heuristics
    ├── hunt/               # Vuln checks + runner
    ├── findings/           # CVSS calculator + findings CLI
    └── report/             # Report builder + Jinja2 templates
rust/
├── portscan/               # mewtwo-portscan: rate-limited TCP connect scanner (standard library only)
└── fast/                   # mewtwo_fast: PyO3 module (content scan, scope matcher)
```

---

## Safety: the scope guard

Every request Mewtwo sends to a target goes through one scope guard (`mewtwo/guard.py`):

- **Scope:** add rules in the dashboard's Scope view, import them from a HackerOne or Bugcrowd program
  (API or exported file, always reviewed before saving), or use `mewtwo scope add '*.example.com' --type in` and `--type out`. Out-of-scope rules always win, and
  with no in-scope rules nothing is sent. Redirects are checked too. Test a URL with `mewtwo scope check <url>`.
- **Program rules:** the dashboard's Program view, or `mewtwo program set --rate 2 --header 'X-Bug-Bounty: <handle>'`
  (see `mewtwo program show`). API tokens for imports are used for one request and never stored or logged.
- **Dry run:** `mewtwo --dry-run hunt run` sends nothing and logs what it would have sent.
- **Adaptive pacing:** on top of the program's rate limit, Mewtwo reads each response and backs off on its
  own when a target pushes back — HTTP 429, a `Retry-After` header, a WAF challenge/block page
  (Cloudflare, Akamai, Sucuri, DataDome, Imperva, or a telltale block body), or a sudden jump in latency.
  Backoff is fast (the gap doubles) and recovery is slow (it eases back only after a run of clean
  responses), so a scan rides just under what the target tolerates instead of getting banned. It **only
  ever slows down within the rate limit — it can never send faster than the configured rate.** It is on
  by default; turn it off with `MEWTWO_PACING=0`, and cap how slow it may get with
  `MEWTWO_MAX_PACE_INTERVAL` (seconds, default 30). Each backoff is noted in `requests.jsonl` (`pace`,
  `backoff`).
- **Log:** every request (sent, blocked, dry-run) is in `<workspace>/requests.jsonl`; `mewtwo requests` summarises it.

Only test programs you're authorised to test, within their published scope and rules.

---

## Development

```bash
pip install -e ".[dev]"
pytest -q                     # runs against a local vulnerable lab (127.0.0.1 only)
cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cd rust/fuzz && cargo +nightly fuzz run glob -- -max_total_time=60   # also: scope, ports (needs cargo-fuzz)
python -m tests.lab.app       # start the lab by hand on http://127.0.0.1:8088
```

Roadmap: see [`docs/REDESIGN.md`](docs/REDESIGN.md). Changes: [`CHANGELOG.md`](CHANGELOG.md).

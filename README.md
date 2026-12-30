<h1 align="center">Mewtwo</h1>

<p align="center"><b>The bug bounty sidekick that can't go out of scope.</b><br>
Recon → attack surface → planned, non-destructive tests → IDOR/BOLA across accounts → one clean report.
Every request goes through a scope guard written in code. It never submits for you.</p>

<p align="center">
  <a href="https://github.com/MithunSreeram/Mewtwo/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/MithunSreeram/Mewtwo/actions/workflows/tests.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="license: MIT" src="https://img.shields.io/badge/license-MIT-00e5ff"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.10%2B-b388ff">
  <img alt="version" src="https://img.shields.io/badge/version-1.4.0-ff4fd8">
  <a href="CONTRIBUTING.md"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-39ff14"></a>
</p>

<p align="center"><img src="docs/assets/demo.gif" alt="Mewtwo finding that bob can read alice's orders" width="900"></p>

<p align="center"><sub>Real run against the bundled vulnerable lab: import alice's browsing, replay it as bob,
and the attack graph ranks <i>"bob reads alice's data on GET /api/orders"</i> first.</sub></p>

```bash
pipx install "git+https://github.com/MithunSreeram/Mewtwo.git"
```

---

## Safety first, in code

Mewtwo is for **authorized testing only**: bug bounty programs, your own apps, and engagements you have
written permission for. The guardrails are not prompts or good intentions. They are code that every request
passes through (`mewtwo/guard.py`):

- **Scope guard.** No in-scope rules means nothing is sent. Out-of-scope rules always win. Redirects are re-checked.
- **Non-destructive by design.** Planned and AI-proposed payloads that match the destructive denylist are dropped
  before they are sent. The id-swap probe only sends `GET`/`HEAD`/`OPTIONS`.
- **Request caps.** The program's rate limit is a hard floor on request spacing, and autonomous runs have a
  request and time budget (`--max-requests`, `--max-time`).
- **WAF-aware pacing** only ever slows down, never past the rate cap.
- **`--dry-run` everywhere**, and every request (sent, blocked or dry-run) is logged to `requests.jsonl`.
- **No auto-submit, ever.** Reports are files you read and send yourself.

The short version of the rules is in [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

## What it does

| | |
|---|---|
| **Planner** | `mewtwo plan build` turns the mapped attack surface into an ordered graph of bounded, non-destructive objectives, and `mewtwo hunt explore` works the ready ones first. The plan itself sends no traffic. |
| **Authenticated scanning** | Auth profiles (form login, bearer token, basic) with host-bound credentials, auto-refresh on `401`, and `--as alice` on recon, surface and hunt. Most real bugs live behind the login. |
| **IDOR / BOLA** | Two ways in: `mewtwo authz run` replays your captured HAR/Burp traffic as every test account, and `mewtwo authz idswap` has each account try to read the others' objects. |
| **Dedup and triage** | `mewtwo findings triage` folds the same bug across `/users/1`, `/users/2`, … into one impact-ranked cluster. `dedup --apply` only touches drafts, never a status you set. |
| **Report generator** | `mewtwo report scan` writes one shareable write-up per engagement: unique bugs, affected locations, repro steps and a ready-to-run `curl` PoC with session values masked. Markdown, HTML or PDF. |
| **WAF-aware pacing** | Backs off on 429, `Retry-After`, WAF challenge pages (Cloudflare, Akamai, Imperva, …) and latency spikes. Quick to slow down, slow to speed back up, so a scan stays under what the target tolerates instead of getting you banned. |
| **Attack graph** | Hosts, endpoints, params, identities and findings in one graph. `mewtwo graph chains` ranks chains like *XSS → act as the victim* or *same IDOR pattern elsewhere*. |
| **Autonomous mode** | `mewtwo auto` drives recon → surface → authz → hunt inside the guard, with `observe`/`safe`/`active` levels and a checkpoint before anything that sends traffic. |

**No API key needed.** Recon, the authz matrix, the scope guard, triage, the attack graph and reports are all
rule-based. An Anthropic key adds AI extras (planning, ideas, write-ups) with a cheap-model cost cascade, and
`mewtwo ai usage` shows exactly what you spent.

**How it compares:** Burp is where you work by hand, nuclei runs templates at scale, autonomous agents try to hack
on their own. Mewtwo sits next to you, remembers everything about the target, and points at the next thing worth
your time.

## Install

```bash
# Isolated install that puts `mewtwo` on your PATH
pipx install "git+https://github.com/MithunSreeram/Mewtwo.git"

# Or from a clone, for development
git clone https://github.com/MithunSreeram/Mewtwo.git && cd Mewtwo && pip install -e ".[dev]"
```

Python 3.10+. Optional extras: `[web]` dashboard, `[tui]`, `[pdf]` export, and Rust speedups. On Windows,
`scripts/install-windows.ps1` does everything in one script. Details are in [docs/USAGE.md](docs/USAGE.md#installation).

## Quickstart on a real program

```bash
mewtwo init "Acme" --platform hackerone --program-url https://hackerone.com/acme -d acme.com
mewtwo scope add "*.acme.com" --type in
mewtwo scope add "admin.acme.com" --type out          # out-of-scope always wins
mewtwo program set --rate 3 --header "X-Bug-Bounty: yourhandle"

mewtwo recon run -d acme.com     # subdomains, live hosts, URLs, tech, JS secrets, ports
mewtwo surface map               # recon → attack vectors
mewtwo plan build                # order them into objectives (needs an AI key; skip it for a flat list)
mewtwo hunt explore              # test them, through the guard
mewtwo findings triage           # unique bugs, ranked
mewtwo report scan               # one write-up, files only
```

## Demo: scan the bundled vulnerable lab

The repo ships a deliberately vulnerable app (`tests/lab/app.py`) that binds to `127.0.0.1` only. Run the whole
pipeline against it in a couple of minutes, with no target and no API key:

```bash
python -m tests.lab.app &                        # lab on http://127.0.0.1:8088
export MEWTWO_HOME=$(mktemp -d)                  # throwaway workspace

mewtwo init "Local Lab" --domain lab.test
mewtwo scope add 127.0.0.1 --type in
mewtwo program set --rate 50

mewtwo recon crawl http://127.0.0.1:8088
mewtwo surface map --no-ai
mewtwo hunt run --no-ai
mewtwo findings list
mewtwo findings triage

mewtwo findings status <id> confirmed            # confirm the ones you believe
mewtwo report scan --no-ai                       # write-up lands in the workspace's reports/ folder
mewtwo requests                                  # every request it sent, all to 127.0.0.1
```

**What it finds.** Each row is a case the test suite checks on every CI run (`tests/test_hunt_lab.py`,
`tests/test_authz.py`), including the false positives it must *not* report:

| Lab route | Result |
|---|---|
| `/search?q=` | Reflected XSS |
| `/link?to=` | XSS through a `javascript:` URL in `href` |
| `/item?id=` | SQL injection (error-based) |
| `/file?name=` | Path traversal |
| `/go?next=` | Open redirect (and the canary host is never contacted) |
| `/api/orders?id=` as bob | Broken access control / IDOR: bob gets alice's order |
| `/admin/users` as bob | Broken access control: any login reaches the admin list |
| `/safe?q=`, `/api/user?id=`, `/docs?topic=` | Correctly **not** reported: escaped output, JSON, a page that always mentions SQL errors |
| `/api/me`, `/api/profile?id=`, `/public/news` | Correctly **not** reported: your own data, a proper 403, public content |

The two access-control rows come from the authz flow in the GIF above: import alice's HAR with
`mewtwo app import alice.har --session alice`, add bob with
`mewtwo authz session add bob --header "Cookie: session=bob"`, then run `mewtwo authz run`.

**What `mewtwo report scan` writes.** One file per engagement:

- a header with the program, the date and *"N unique bugs (from M findings)"*;
- an executive summary, a findings table (severity, title, class, number of locations) and a severity breakdown;
- one section per unique bug with every affected URL and parameter, the summary, impact, steps to reproduce,
  a ready-to-run `curl` PoC built from the saved request, a trimmed response, and remediation;
- session cookies and tokens shown as placeholders like `<COOKIE_OF_TEST_ACCOUNT>`, so the file is safe to share.

The full walk-through is in [docs/REPORTING.md](docs/REPORTING.md).

## Documentation

- [docs/USAGE.md](docs/USAGE.md): the full command reference (scope, recon, surface, hunt, auth, authz, findings, reports, dashboard, environment variables)
- [docs/REPORTING.md](docs/REPORTING.md): from a scan to a shareable report
- [docs/01-architecture.md](docs/01-architecture.md) onward: how each module works
- [CHANGELOG.md](CHANGELOG.md)

## The scope guard, in detail

- **Scope:** add rules in the dashboard's Scope view, import them from a HackerOne or Bugcrowd program (always
  reviewed before saving), or use `mewtwo scope add '*.example.com' --type in` and `--type out`. Test a URL with
  `mewtwo scope check <url>`.
- **Program rules:** `mewtwo program set --rate 2 --header 'X-Bug-Bounty: <handle>'` (see `mewtwo program show`).
  API tokens for imports are used for one request and never stored or logged.
- **Dry run:** `mewtwo --dry-run hunt run` sends nothing and logs what it would have sent.
- **Adaptive pacing:** on by default. `MEWTWO_PACING=0` turns it off and `MEWTWO_MAX_PACE_INTERVAL` caps how slow
  it may get (default 30 seconds). Each backoff is noted in `requests.jsonl`.
- **Log:** every request is in `<workspace>/requests.jsonl`, and `mewtwo requests` summarises it.

## Development

```bash
pip install -e ".[dev]"
pytest -q                     # runs against the local vulnerable lab (127.0.0.1 only)
cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
python -m tests.lab.app       # start the lab by hand on http://127.0.0.1:8088
```

Want to help? Read [CONTRIBUTING.md](CONTRIBUTING.md) and pick up a
[good first issue](https://github.com/MithunSreeram/Mewtwo/labels/good%20first%20issue). Roadmap:
[docs/REDESIGN.md](docs/REDESIGN.md).

## License

[MIT](LICENSE). Use it only where you are authorized to test.

# Changelog

## Unreleased — scan report generator
### Added
- **`mewtwo report scan`** — one shareable write-up for the whole engagement. Confirmed findings are
  grouped into unique bugs (the same issue across several endpoints becomes one section that lists every
  affected location), ordered by triage priority, each with reproduction steps and a ready-to-run `curl`
  PoC built from the saved request. Session cookies/tokens in the curl are shown as placeholders, so the
  report is safe to share as-is. Renders Markdown, HTML and PDF; writes files only and submits nothing.
- **Clustering (`mewtwo/modules/report/clusters.py`).** The scan report groups findings into unique bugs
  through the findings dedup/triage module (`findings.triage.cluster_findings`): near-duplicate findings
  across id-templated sibling endpoints fold into one section, impact-ranked. Within each cluster the
  report picks the member with a replayable request so its curl PoC works. If the triage module is
  unavailable it falls back to one cluster per finding, so a report is always produced.
- Run guide `docs/REPORTING.md` (install → scan → confirm → report) and a one-line `pipx` install.

### Changed
- `report.builder` factors AI write-up enrichment and the executive summary into shared helpers
  (`enrich_findings`, `build_executive_summary`); `report generate` and `report scan` reuse both, so a
  second report over the same findings still pays nothing. No change to `report generate`'s output.

## Unreleased — WAF and rate-limit-aware pacing
### Added
- **Adaptive pacing in the request layer** (`mewtwo/guard.py`): every HTTP request to a target now goes
  through a `Pacer` that reads the response and widens the gap between requests when a target pushes
  back — HTTP 429, a `Retry-After` header (honoured as a hard pause, capped at 5 minutes), a WAF
  challenge/block page (Cloudflare `cf-mitigated`, Akamai `AkamaiGHost`, Sucuri, DataDome, Imperva, or a
  known block body on a 403/503), or a sudden rise in latency. Backoff is multiplicative and recovery is
  additive after a run of clean responses (AIMD), so scans ride just under a target's tolerance instead
  of getting rate-limited or banned. The pacer is shared process-wide via the active `Policy`, so a 429
  seen on one request path slows every path (recon, surface, hunt, explore, authz).
- The pacer **only ever slows within the rate limit — it can never send faster than the configured
  rate**: the program's `1/rate` spacing stays the floor; pacing adds delay on top, never subtracts. The
  scope guard, non-destructive denylist and request caps remain the only enforcement, unchanged.
- `MEWTWO_PACING` (default on) turns pacing off; `MEWTWO_MAX_PACE_INTERVAL` (default 30 s) caps how slow
  it may get. Each backoff is logged to `requests.jsonl` as `pace` and `backoff`.
- `tests/test_pacing.py` and three lab endpoints (`/throttle`, `/status`, `/waf`) covering classification,
  backoff/recovery, the rate-cap floor, Retry-After, latency slowdown, and the full path through the guard
  client against a throttling target.

## Unreleased — findings dedup and triage
### Added
- **`mewtwo findings triage` and `mewtwo findings dedup`** (`mewtwo/modules/findings/triage.py`): a layer
  above the exact-signature dedup in `FindingRepository.upsert`. It folds *near*-duplicate findings — the
  same bug across templated or sibling endpoints (`/users/1/profile`, `/users/2/profile`), paginated URLs
  or query-value variants — into one cluster, and ranks the clusters by impact so the noise is cut before
  anything reaches a report.
  - Clustering is deterministic (no AI, no requests): two findings cluster only when they share a vuln
    class, a host, an id-templated URL and the injected parameter. URL templating folds all-digit, UUID,
    long-hex and long mixed-token path segments and drops query *values* (keeping the sorted set of keys),
    while plain words, slugs and distinct hosts stay apart — so id-only variants collapse but genuinely
    distinct endpoints don't.
  - Impact ranking blends the representative's severity, the most-advanced status in the cluster, and a
    small capped breadth bonus for the number of distinct affected endpoints (never enough to jump a
    severity tier).
  - `findings triage` is read-only (add `--details` to list endpoints per cluster). `findings dedup`
    previews by default; `--apply` marks the near-duplicate **drafts** as `duplicate` and keeps the
    highest-impact representative. A `confirmed`/`reported`/`accepted` status a human set is never touched,
    mirroring the rule that a hunt re-run must not downgrade an advanced status.

## Unreleased — follow-ups to the Rust ports
### Added
- **Cross-account id-swap probe (`mewtwo authz idswap`)** — active broken-object-level-authorization
  (BOLA / IDOR). Where the authorization *matrix* replays captured traffic, this probe is active and
  symmetric: register the objects two (or more) test accounts each own (`mewtwo authz object add
  --owner <acct> <url>`, or `authz object discover` from captured traffic), and each account tries to
  read the others' objects. A reply that returns the owner's object (same status and data) is a draft
  IDOR/BOLA finding; a 401/403/redirect/404 is a proper denial, and an endpoint an anonymous request
  can read is public — neither is reported. It builds on authenticated scanning: each account logs in
  through its auth profile (or a static authz identity), and its host-bound session is used to fetch.
  **Read-only by design** — only safe methods (GET/HEAD/OPTIONS) are ever sent, an object reference
  with any other method is dropped, and another account's data is compared, never changed. Every
  request goes through the scope guard, and `--dry-run` sends nothing. It ties into the plan:
  `mewtwo hunt explore --as <a> --swap-with <b>` works an *authorization* objective on the ready
  frontier with the id-swap probe (recording the objective's finding/no-finding so dependents
  unblock) instead of the AI-payload explorer, and runs a flat pass when there is no plan.
- **Authenticated scanning (`mewtwo auth`)**: log in once and scan behind the login. An *auth
  profile* is the recipe for a test identity — a form login (captures the Set-Cookie and/or a token
  from the JSON response), a static bearer token, or HTTP basic — with optional token/session
  refresh (a refresh endpoint, or re-login) on expiry. Run `recon run --as <name>`, `recon crawl
  --as`, `surface map --as` and `hunt explore --as` to crawl, map and test while logged in, so
  endpoints that only exist behind the login are discovered and exercised. Credentials are
  *host-bound* (a token for `app.example.com` is never attached to another host, even one in scope),
  and the login, the refresh and the authenticated traffic all go through the scope guard exactly as
  everything else does — nothing here opens its own client or bypasses the guard, and `--dry-run`
  sends no login so the scan simply runs unauthenticated. `mewtwo auth login <name> --save-authz`
  hands the live session to the authorization matrix. Credentials live only in the workspace DB (or
  an env var you name) and are never written to the request log.
- **Release workflow** (`.github/workflows/release.yml`): builds the `mewtwo_fast` wheel (manylinux2014,
  macOS universal2, Windows) and the `mewtwo-portscan` binary for each, smoke-tests them and writes
  SHA-256 checksums. A pushed `v*` tag creates a *draft* release; pull requests that touch `rust/` only
  build.
- **`scripts/install-windows.ps1`**: one script that checks prerequisites, clones, makes a venv,
  installs, builds the Rust parts, runs pytest and cargo test, and smoke-tests against the local lab.
  CI runs it on Windows PowerShell 5.1.
- **cargo-fuzz targets** (`rust/fuzz`) for the glob translator, the scope matcher and the port-list
  parser; CI runs each for a minute.
- The port scanner tries ports side by side on threads (`--max-in-flight`, default 32) while keeping
  to the rate limit, knows nmap's top 1000 ports (`--ports top1000`), and the recon run scans up to 4
  hosts at once with the rate limit split between them. Each attempt reaches `requests.jsonl` as it
  happens. Services and versions are named from SSH, SMTP, FTP, POP3, IMAP and VNC greetings.
- CI runs the Rust tests on Linux, macOS and Windows.

### Changed
- **The JS endpoint regex is bounded** (`[^;]{0,200}?` instead of `[^;]*`), so the Python scan can no
  longer be stalled by hostile JavaScript (a 104 KB file: about 4.5 s before, under 20 ms now). Paths
  more than 200 characters after an `import`/`fetch`/`require` call are no longer reported.
- **One HTTP client per step**: the crawl, the JS sweep, tech fingerprinting and liveness probes reuse
  one guarded client instead of opening one per request (no fresh TLS handshake each time).
- **AI triage no longer blocks the event loop**: hunt checks and `hunt explore` run the Claude calls in
  a worker thread, so the dashboard and other requests keep moving during each call.
- Port scans on Windows wait 2.5 s per connection (Windows takes about 2 s to report a refused one).
- On Windows without symlink rights, the active workspace is stored in a `current` file.
- `mewtwo-portscan` next to the running Python (in a venv's `bin`/`Scripts`) is found without `PATH`.

## Unreleased — Rust ports
### Added
- **`mewtwo-portscan`, a Rust port scanner** (`rust/portscan`, standard library only). `recon ports` and
  the recon run use it instead of nmap when it is installed: it keeps to the program's rate limit, every
  connection attempt is written to `requests.jsonl`, and each port is checked against the scope, so an
  out-of-scope rule with a port is honoured. nmap stays the fallback (and the way to get `-sV` versions).
  `recon ports --ports 22,80,8000-8100` picks exact ports.
- **`mewtwo_fast`, an optional Rust module** (`rust/fast`, PyO3 + maturin) for the JS secret and endpoint
  scan, the crawler's link and form extraction, and the scope matcher. It releases the GIL, and the JS
  scan now runs in a worker thread when it is installed, so a big bundle no longer stalls the event loop.
  The Python code stays the reference: tests run both on thousands of random inputs (and the imported
  scope fixtures) and fail on any difference, and anything the Rust side can't treat identically goes to
  Python. `MEWTWO_NO_RUST=1` switches it off.
- CI builds and tests the Rust code (fmt, clippy, cargo test), and runs the Python suite on 3.10 and 3.12
  both with and without the Rust parts.

## Unreleased — cheaper AI calls, better write-ups
### Added
- **AI test mode (`mewtwo hunt explore`).** A third hunt mode. The model uses its own knowledge of web
  vulnerabilities to propose payloads for a parameter — including classes Mewtwo has no scripted check for,
  such as server-side template injection — and Mewtwo tests each one and checks a deterministic proof
  (a marker that was absent from the baseline, a status code, or a repeated timing delay). Proven candidates
  go through the same Haiku triage before they are saved as findings (tagged as AI-generated). Mode 1
  (`hunt run --no-ai`) and mode 2 (`hunt run`) are unchanged.
  - **The two hard limits are enforced by the toolkit, not the model.** Every request still goes through the
    scope guard (the model picks a parameter and a value; Mewtwo builds the URL from the vector's own host and
    path), and payloads are non-destructive proof-of-concept only: a destructive-payload denylist drops
    anything that deletes, drops, truncates or overwrites data or runs a system-changing command before it is
    sent, payload length is capped, and a timing probe is capped at 5 seconds.
  - Planning runs on Sonnet (judgment), triage on Haiku (bulk); nothing uses Opus. `--max-vectors` (default 20)
    and `--max-tests` (default 4) bound the spend, and `--dry-run` sends nothing. Needs `ANTHROPIC_API_KEY`.

### Changed
- **Judgment model is now Sonnet 5.5** (`MEWTWO_MODEL` default `claude-sonnet-5-5`, was Opus 5.5). Recon and
  surface analysis, attack chains, the report summary, ideas, payloads and `ask` run on it at half the price.
  Bulk calls (hunt triage, finding write-ups) stay on Haiku 5.5. Nothing defaults to Opus any more.
- **Effort level per AI task.** Each call sends `output_config.effort`: low for triage, write-ups and the report
  summary; medium for recon/surface analysis, payloads and `ask`; high for ideas and attack chains. Before, no
  effort was set, so every call thought at the model's default. Override one task with `MEWTWO_EFFORT_<TASK>`.
- Server-side refusal fallbacks are no longer sent on Haiku calls; Haiku has none.
- **Smaller prompts.** Recon, surface, chain and summary prompts send compact JSON with only the fields a
  model can use (no DB ids or timestamps). On a recon-heavy workspace the recon prompt drops from about 14,000 to
  about 3,500 tokens. The attack-chain prompt keeps the 40 most severe findings.
- **JS secrets are masked in prompts.** Recon analysis sees each secret's type, source and a 4-character prefix,
  never the raw key or token. Endpoints keep their path.

### Security
- **Dashboard access token.** `mewtwo serve` makes a random token each run and opens the dashboard with it in
  the URL fragment. Every `/api/` request needs it (`X-Mewtwo-Token`) and the live-log WebSocket needs it
  (`?token=`), so other programs and users on the machine, or on the network with `--host 0.0.0.0`, can no
  longer start scans, change scope or read findings and JS secrets.
- State-changing dashboard requests with no `Origin` header are refused.
- **`mewtwo recon ports <host>` checks scope.** It used to run nmap against whatever host you typed. It now
  refuses a host that isn't fully in scope (the same rule the recon run uses), honours `--dry-run`, and rejects
  arguments that start with `-`.
- The dashboard's CSP allows WebSocket connections only to its own address (was any `ws:`/`wss:` host).

### Fixed
- **Write-ups now see the captured request and response.** `enrich_finding` used to get only the title and the
  check's one-line description, so its reproduction steps were guesses. It now gets the finding's stored
  request, response and notes (capped at about 7,000 characters) and is told to stick to what they show.
- **A declined bulk call no longer drops a finding.** Haiku has no server-side refusal fallback, so when it
  declined a hunt triage the finding was silently treated as not real. A declined Haiku request is now sent once
  more on the judgment model (with its own fallback).
- **Reports no longer pay for the same write-ups twice.** `report generate` wrote missing descriptions and
  impact for each finding but kept them only in memory, so every report wrote them again. They are now saved to
  the finding, and the executive summary is reused while the findings are unchanged.
- `ai analyze --phase recon` and the surface map's AI expansion no longer call the API when there is no recon
  data to analyze.

## 1.4.0 — web dashboard on v1 (16 Dec 2026)
### Added
- **`mewtwo serve`: local web dashboard** (`pip install -e ".[web]"`), ported from the October branch onto
  v1. Overview with the engagement workflow, Subdomains, URLs, Tech, JS Secrets, Attack Surface, Findings
  (severity filter, search, detail drawer), a Scope editor, and a new **Requests** tab showing the scope
  guard's log (sent / blocked / dry-run). Recon, surface map and hunt run as background jobs with their
  console output streamed live.
- **Every dashboard job goes through the scope guard.** Jobs call the same runners as the CLI; each job pins
  the guard to the active workspace's current scope and program rules, workspace switches are refused while a
  job runs, and `mewtwo --dry-run serve` dry-runs every job. The sidebar shows what the guard will enforce.
- Browser hardening: Host allowlist (DNS rebinding), loopback-only clients, CSRF header + Origin check on
  state-changing requests, Origin check on the WebSocket, CSP / frame / nosniff headers. See `docs/deployment.md`.
- `python -m mewtwo` and `scripts/mewtwo-serve.{sh,bat,ps1}` launchers.

### Not carried over from the October branch
- Safety tiers, the per-run rate override, the "enforce scope" toggle and env-var auth: v1 has no tiers, the
  rate and headers come from `mewtwo program set`, and scope is always enforced.
- The October checks, nuclei, DNS intel, favicon hashing, param miner and its separate AI agent: they built
  their own HTTP clients. Port them one at a time through `guard.client()` if you still want them.

## 1.3.0 — AI cost cascade + usage accounting (7 Dec 2026)
### Added
- **Two-tier AI model cascade.** Judgment work (ideas, report summary, recon/surface analysis, attack
  chains, payloads) runs on the strong model (`MEWTWO_MODEL`, default `claude-opus-5-5`); high-volume
  mechanical calls (hunt triage, finding enrichment) run on a cheaper bulk model (`MEWTWO_FAST_MODEL`,
  default `claude-haiku-5-5`) — much cheaper on those calls with no quality loss. Set
  `MEWTWO_FAST_MODEL` equal to `MEWTWO_MODEL` to disable the cascade.
- **Token usage + cost accounting.** Every API call is logged (one JSON line per call) to the
  workspace's `ai_usage.jsonl` with model, tokens and an estimated cost. `mewtwo ai usage` totals it
  by model and by task and shows the estimated spend. Logging never breaks a hunt (best-effort).
- Reminder surfaced in `ai usage`: the core toolkit runs with **no API key**; AI is an optional add-on.

## 1.2.2 — performance (7 Dec 2026)
### Changed
- **Attack graph is indexed.** `out()`/`into()`/`of_kind()` use adjacency and kind indexes instead of scanning
  every edge/node, and graph build no longer links hosts in O(n^2). On a large target this is ~500x faster edge
  lookups, so `graph chains` and `auto` stay instant as a workspace grows.
- **Hunt runs each check once per URL+params.** Overlapping attack vectors (the same endpoint mapped under two
  categories) no longer make a check hit the same endpoint twice — fewer requests to the target, faster runs.
- **Database indexes on `target_id`** (and `repro_runs.finding_id`) for the hot tables, so large workspaces
  (thousands of urls / traffic / findings) don't full-scan on every status, graph build or report.

## 1.2.1 — findings de-duplication (7 Dec 2026)
### Fixed
- Findings are now de-duped by signature (vuln class + URL + parameter): a hunt re-run, or two attack vectors that
  overlap on the same endpoint, no longer create duplicate findings. A re-run never downgrades a status a human
  already advanced (e.g. a `confirmed` finding stays confirmed).

## 1.2.0 — autonomous mode (7 Dec 2026)
### Added
- `mewtwo auto`: an agent that plans and drives Mewtwo's own phases (recon → surface → authz → hunt), re-planning
  after each one from the attack graph, then ranks the chains worth testing by hand.
  - **Three levels:** `--level observe` (no traffic, plan only), `safe` (GET-only through the guard), `active`
    (payload checks too). It never replays write methods (POST/PUT/DELETE) on its own and never submits.
  - **Budget:** `--max-requests`, `--max-time`, `--max-actions` (trial defaults: 60 / 180s / 12).
  - **Checkpoints:** asks before every phase that sends traffic, unless `--yes`.
  - **Graceful without AI:** the planner is rule-based, so `auto` runs with no API key — you only lose AI
    narration/re-ranking. The AI agent is a trial add-on, the core hunting tool is not gated.
- Every request still goes through `mewtwo.guard`: scope, rate limit and the request log all apply in auto mode.

## 1.1.0 — attack graph + start screen (7 Dec 2026)
### Added
- `mewtwo graph`: attack graph built on demand from the workspace (hosts, ports, tech, endpoints, params, leaked-secret
  *types*, identities and their authz verdicts, findings, ideas). Sends no traffic; secret values never enter it.
- `mewtwo graph chains`: ranked attack-chain candidates with the path and a "how to test" line: cross-identity reads
  (BOLA), leaked keys on hosts with endpoints, XSS → logged-in endpoints, SSRF → internal ports, IDOR pattern repeats,
  unvisited JS routes with object IDs, versioned non-web services.
- `mewtwo graph show QUERY` (neighbours) and `mewtwo graph export --format json|cypher|dot` (Neo4j / Graphviz).
- Start screen when `mewtwo` runs with no command (also `mewtwo banner`).

## 1.0.0 — report studio (27 Nov 2026)
### Added
- `mewtwo findings reproduce ID [--times 2]`: replays the saved request through the scope guard and compares it with the
  saved response (status, redirect Location, body similarity). Runs are stored; dry-run never counts as reproduced.
- `mewtwo report draft ID --platform hackerone|bugcrowd [--keep-auth]`: report from saved evidence with a curl repro;
  auth values become placeholders by default.
- Pre-submit checklist (`report checklist`): in scope, not an excluded vuln class, reproduced twice (latest run ok),
  confirmed, impact written (`report impact`), duplicate search and manual verification ticked (`report check`).
- Hunt findings now keep the raw request/response as evidence (needed for reproduce and curl).
### Changed
- `mewtwo report submit` is manual-only: it refuses until the checklist is green, then prints the final report for you
  to paste, and `--mark-reported` updates the status.
### Removed
- HackerOne/Bugcrowd API auto-submit (`report/submit.py`). The guard is now the only place that builds HTTP clients.

## 0.6.0 — recon diff + ideas board + AI analyst (27 Nov 2026)
### Added
- Snapshots after every `recon run`, `recon crawl` and `app import`. `mewtwo recon snapshots` lists them and
  `mewtwo recon diff [--from ID --to ID] [--json]` shows new/removed subdomains, ports, tech, endpoints, parameters and
  JS findings. New attack surface is where duplicates are rarest. JS secrets are stored in snapshots only as a hash.
- `mewtwo ideas`: a hypothesis board per endpoint (`ideas add/list/show/set --status idea|testing|dead_end|finding --note`).
- `mewtwo ideas suggest`: the AI analyst reads only stored data (endpoint templates, ID params, who saw what, unvisited JS
  routes, latest diff, authz verdicts, tech, program exclusions) and proposes ranked hypotheses. It sends no traffic and
  never sees cookies, auth headers or response bodies.
### Changed
- AI calls default to `claude-opus-5-5`, use server-side fallbacks and treat a refusal as "no result".

## 0.5.0 — app model + authorization matrix (27 Nov 2026)
### Added
- `mewtwo app import <file> --session alice`: import a HAR (browser dev tools) or Burp XML (Save items). Sends nothing;
  out-of-scope entries are kept for reference and never replayed.
- `mewtwo app endpoints [--unvisited]`: endpoints by method + path template (`/api/orders/{id}`), parameters, ID-like
  parameters (IDOR candidates), who saw them, and JS-discovered routes you never visited ("test first").
- `mewtwo authz session add bob --header 'Cookie: session=...'` (+ `list`, `remove`).
- `mewtwo authz run`: replays captured requests as every session and as anonymous, through the scope guard.
  Verdicts: same / denied / different / public. "Same data as the owner" becomes a draft IDOR / broken access control
  finding with the owner's and the other identity's responses as evidence. Public endpoints (anonymous gets the same)
  are never reported. Only GET/HEAD/OPTIONS unless `--unsafe-methods`.
- `mewtwo authz matrix`: endpoint × identity table.
- Lab: a logged-in area (alice/bob/admin) with an IDOR, a broken admin check, and three correct endpoints; tests prove
  the matrix flags only the two real bugs.

## 0.4.0 — precise checks (27 Nov 2026)
### Changed
- **XSS:** marker-based and context-aware. HTML responses only; a probe shows which characters survive; a confirming
  payload carrying a unique marker must come back intact where it would execute (new tag, attribute breakout, or
  `javascript:` at the start of href/src/action). Escaped reflections and JSON APIs are no longer reported.
- **Open redirect:** uses the reserved, never-resolving `mewtwo-redirect.example` as the target, never follows the
  redirect, and decides from the `Location` header resolved the way a browser would.
- **SQLi:** read-only probes only (removed `'; DROP TABLE users--`); error-based findings need errors that are not
  already on the normal page; boolean-blind needs a stable TRUE response that looks like the baseline.
- **Path traversal:** generic names (`name`, `f`, `key`) count on file-ish paths; skipped when the normal page already
  shows passwd-like content.
- **Surface map:** parameter names are matched as whole words/parts (`id` matches `user_id`, not `hidden`); a `file`
  parameter is no longer called an upload (needs `/upload` in the path or a file input); new vectors for reflection
  candidates on HTML pages and path traversal candidates; two parameters on one URL are no longer merged.

### Tests
- Lab gained `/item` (SQL error), `/docs` (always mentions SQLSTATE), `/link` (javascript: in href). The three v0.2
  known gaps now pass, plus tests for the new cases, read-only SQLi probes and the redirect canary.

## 0.3.0 — scope guard (27 Nov 2026)
### Added
- `mewtwo/guard.py`: every request to a target goes through one transport that checks scope, applies the program's
  rate limit and headers, and logs to `<workspace>/requests.jsonl` (sent / blocked / dry-run). Redirects are checked too.
- Scope rules: `example.com`, `*.example.com`, `example.com:8443`, `example.com/api/*`, `https://example.com`. Out-of-scope
  rules always win. No in-scope rules = nothing is allowed.
- `mewtwo --dry-run <command>`: nothing is sent; the log shows what would have been.
- `mewtwo program set --rate 2 --header 'X-Bug-Bounty: handle' --exclude-vuln ... --notes ...` and `program show`.
- `mewtwo scope check <url>` (which rule decides) and `mewtwo requests` (request log summary).
- Passive OSINT sources (crt.sh, HackerTarget, Wayback) use a separate client that can only reach those hosts.
- Port scans only run on hosts fully in scope, and never in dry-run.
- Test that fails if any module builds its own httpx client.

### Changed
- `recon run` refuses to start without in-scope rules (it used to invent `*.domain` on its own).

## 0.2.0 — it runs (27 Nov 2026)
First step of the hunter-first redesign (`docs/REDESIGN.md`).

### Fixed
- `pip install -e .` failed: `pyproject.toml` pointed at a build backend that doesn't exist (`setuptools.backends.legacy`); now `setuptools.build_meta`.
- `mewtwo init` crashed on every fresh install (`no such column: root_domain`): the column is now part of the schema, and v0.1 databases get it added when opened.
- **Scope safety:** `recon run -d <domain>` ignored the domain and recon'd a name derived from the workspace (e.g. "HackerOne Example" -> `hackerone.example`). Recon now uses only the domain you pass (or the one saved at `init`), and stops with an error if there is none.
- Crawler and JS analysis only tried `https://`; they now fall back to `http://`.

### Added
- `tests/lab/app.py`: a deliberately vulnerable local app (127.0.0.1 only) with one known case per route. Run it by hand with `python -m tests.lab.app`.
- pytest suite covering init, recon scope, and the full pipeline (crawl -> surface -> hunt -> findings) against the lab.
  Known gaps for v0.4 are marked `xfail(strict=True)`: XSS false positives on an HTML-escaped page and a JSON API, and missed path traversal.
- GitHub Actions workflow running the tests on Python 3.10 and 3.12.

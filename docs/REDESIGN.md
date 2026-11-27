# Mewtwo v1 — redesign from a hunter's point of view

Status: proposal (27 Nov 2026). Written after reading the whole codebase and running v0.1 end to end against a local
vulnerable lab. Nothing here is implemented yet; the phases at the bottom say what to build first.

---

## 1. Where bugs actually come from

On mature programs, the paid findings rarely come from spraying payloads at every parameter. They come from:

| Source | Why it pays | What a tool can do |
|---|---|---|
| **Broken access control / IDOR** | The most common high-impact class; scanners can't see it because it needs two users | Replay the same requests as different users/roles and diff the responses |
| **New or changed attack surface** | New subdomains, endpoints, JS bundles and parameters are tested by fewer people, so fewer duplicates | Re-run recon on a schedule and alert on *what changed* |
| **Endpoints hidden in JavaScript** | APIs the UI doesn't show yet (admin routes, v2 APIs, debug flags) | Extract routes, params and keys from JS and track them over time |
| **Business logic and auth flows** | Unique to each app, so no scanner covers it | Help the hunter model the app and keep track of hypotheses; can't be automated |
| **Forgotten assets** | Old staging hosts, takeovers, exposed panels | Recon + fingerprinting + a short list of high-signal checks |

Generic payload spraying finds little, produces duplicates and false positives, and is the fastest way to get rate-limited
or banned from a program. Mewtwo's job is to **make one hunter faster and safer**, not to replace them with a scanner.

## 2. Verdict on v0.1

| Part | Keep / change | Why |
|---|---|---|
| Models, storage, workspaces, export/import | **Keep** | Clean separation (Pydantic models + repositories). Good base. |
| Scope entries | **Rebuild as the core** | Today only the crawler checks scope; hunt never does, and out-of-scope rules are never read. `recon run -d` ignores the domain and derives one from the workspace name. On real programs this is the most dangerous gap. |
| Recon (subdomains, ports, tech, crawl, wayback, JS) | **Keep, make it diff** | Useful, but a one-shot run. Value comes from comparing runs. Crawler is https-only today. |
| Surface heuristics | **Shrink** | Labels are often wrong (`?name=` called a file upload, no XSS vector for `?q=`). Becomes an "app model" fed by real traffic instead of guesses from URL names. |
| Hunt payload checks (11 classes) | **Demote to "smoke checks"** | Found the real XSS and open redirect in the lab, but also flagged an HTML-escaped page and a JSON API as XSS. Keep a few precise, low-noise checks; for wide template scanning, call nuclei instead of re-implementing it. |
| Findings + CVSS | **Keep** | |
| Reports | **Keep, improve** | Draft per platform. **Never auto-submit**: a human reviews and submits every report. |
| AI module | **Re-aim** | From "AI decides if it's a bug" to "AI as analyst": reads JS/traffic, proposes hypotheses, drafts reports. AI never sends traffic on its own. |

## 3. The new shape: six parts

### A. Scope guard (the core everything else goes through)
- One HTTP client for the whole tool. **Every request** passes through it: in-scope check (hosts, wildcards, ports, paths),
  out-of-scope rules (always win), per-program rate limit, required headers (e.g. `X-Bug-Bounty: <handle>`), and a request log.
- A program profile per workspace: assets, out-of-scope list, eligible/ineligible vuln types, rate limit, required headers,
  notes on rules ("no automated scanning on X"). Import from a pasted scope table; confirm by hand.
- `--dry-run` everywhere: prints what would be sent, sends nothing.
- A test that fails the build if any module creates its own `httpx` client.

### B. Recon that diffs
- Each run is a snapshot. `mewtwo recon diff` shows what's new since the last run: subdomains, open ports, technologies,
  JS files (by hash), endpoints, parameters.
- Wrap proven tools where they exist (subfinder, httpx, katana, gau) and keep Mewtwo's own code for glue, storage and diffing.
- Optional schedule (e.g. weekly) with a short "new attack surface" summary.

### C. App model from real traffic
- Import what the hunter already captured: HAR, Burp or Caido history.
- Build the app model: endpoints, methods, parameters, object IDs (numeric, UUID, hashes), auth type, which role saw what.
- Merge with JS-extracted routes; mark endpoints seen in JS but never in traffic ("unvisited" = test first).

### D. Authorization matrix (the main bug finder)
- Register 2+ sessions (user A, user B, low-priv, logged-out) as header/cookie sets.
- Replay captured requests as each session and diff status, length and key fields (Autorize-style).
- Output: a matrix of endpoint × role with "same data as owner" highlighted as IDOR/BAC candidates, with both requests and responses saved as evidence.
- Safe by default: only safe methods (GET/HEAD) unless the hunter opts in per endpoint, and only on in-scope hosts with test accounts the hunter owns.

### E. Hypothesis board + AI analyst
- Per endpoint: notes, hypotheses ("can user B read order IDs of user A?"), status (idea / tested / dead end / finding).
- AI reads the app model, JS and diffs and **suggests** ranked hypotheses with reasons; the hunter decides what to test.
- AI never sends traffic. It works only on stored data, so it can't break scope or rate limits.

### F. Report studio
- From a confirmed finding: title, summary, steps to reproduce built from the saved requests, impact, CVSS, remediation.
- Platform templates (HackerOne, Bugcrowd). Draft only; the hunter edits and submits on the platform.
- A pre-submit checklist: in scope? eligible vuln type? reproduced twice? searched the program's public disclosures for duplicates?

## 4. A real session with v1

```
mewtwo program add acme --platform hackerone        # paste scope, set rate limit + headers
mewtwo recon run && mewtwo recon diff               # what's new since last week?
mewtwo app import burp-history.xml                  # build the app model from your own browsing
mewtwo authz sessions add userA userB               # two test accounts you own
mewtwo authz run --safe                             # replay as each user, diff the responses
mewtwo ideas                                        # AI-ranked hypotheses + your notes
mewtwo report draft <finding>                       # platform-ready draft for you to review
```

## 5. What not to build
- A general vulnerability scanner (nuclei, Burp and ZAP exist; integrate if needed).
- Auto-exploitation or auto-submission of reports.
- Anything that sends traffic outside the program's scope, or more traffic than its rules allow.

## 6. Phases

| Phase | Done when |
|---|---|
| **v0.2 — it runs** | `pip install -e .` works; `init` no longer crashes; `recon run -d` uses the given domain; crawler falls back to http; a local vulnerable lab + pytest cover init → crawl → surface → hunt → findings; CI runs the tests. |
| **v0.3 — scope guard** | Single guarded client; out-of-scope rules enforced; rate limit + headers per program; request log; `--dry-run`; a test proves no module bypasses the guard. |
| **v0.4 — precise checks** | XSS uses a unique marker and checks the reflection context and content type; open redirect doesn't follow the redirect; SQLi/IDOR compare against a baseline. The lab test for the escaped page passes (no false positive). |
| **v0.5 — app model + authz** | HAR/Burp import; session sets; authz replay matrix with evidence; JS routes merged and marked unvisited. |
| **v0.6 — recon diff + ideas board** | Snapshots + `recon diff`; hypothesis board; AI suggestions from stored data only; current Claude model as default. |
| **v1 — report studio** | Platform drafts from saved evidence + pre-submit checklist; manual submission only. |

Every phase ships with lab tests for what it adds.

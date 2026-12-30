"""All prompt templates — typed functions, no f-strings at call sites."""

from __future__ import annotations

import json


def _compact(data) -> str:
    """Compact JSON for prompts: no indentation or padding, which cuts input tokens by about a third."""
    return json.dumps(data, separators=(",", ":"), ensure_ascii=False, default=str)


def _pick(row: dict, keys: tuple[str, ...]) -> dict:
    """Only the fields a model can use, with empty values dropped (DB ids and timestamps add tokens, not signal)."""
    return {k: row[k] for k in keys if row.get(k) not in (None, "", [], {})}


def _mask_secret(row: dict) -> dict:
    """A JS secret without its raw value: endpoints keep their path, real secrets keep only a short prefix,
    so API keys and tokens found in recon never leave the machine in a prompt."""
    out = _pick(row, ("secret_type", "source_url", "confidence"))
    value = str(row.get("value") or "")
    if value:
        if row.get("secret_type") == "endpoint":
            out["value"] = value[:200]
        else:
            out["value"] = f"{value[:4]}... ({len(value)} chars, masked)"
    return out


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
MAX_CHAIN_FINDINGS = 40


_PURPLE_TEAM_PERSONA = """You are a senior security researcher with deep offensive and defensive expertise.
You think like a red teamer discovering vulnerabilities but document like a blue teamer producing
clear, actionable security reports. You are thorough, precise, and avoid false positives."""


def recon_analysis_system(workspace_context: str = "") -> str:
    ctx = f"\n\nWorkspace context:\n{workspace_context}" if workspace_context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You are analyzing reconnaissance data for a bug bounty target.
Your job is to identify high-value attack surface from the recon output.{ctx}

Focus on:
- Admin panels, staging/dev environments, API gateways, authentication endpoints
- Technology stacks with known vulnerability patterns
- Exposed secrets, hardcoded credentials, or internal endpoints in JavaScript
- Unusual ports or services that warrant investigation
- Subdomains that suggest privileged functionality (admin, internal, api, dev, staging)"""


def recon_analysis_user(
    subdomains: list[dict],
    technologies: list[dict],
    js_secrets: list[dict],
) -> str:
    return f"""Analyze this reconnaissance data and identify the most promising attack vectors.

SUBDOMAINS ({len(subdomains)} total):
{_compact([_pick(d, ("hostname", "is_alive", "status_code")) for d in subdomains[:50]])}

TECHNOLOGIES DETECTED:
{_compact([_pick(t, ("name", "version", "category", "host")) for t in technologies[:30]])}

JS SECRETS/ENDPOINTS (secret values are masked):
{_compact([_mask_secret(x) for x in js_secrets[:20]])}

Return a list of attack vectors using the provided tool. Be specific — include the exact URL/endpoint
and explain why each vector is interesting."""


def surface_expansion_system(workspace_context: str = "") -> str:
    ctx = f"\n\nWorkspace context:\n{workspace_context}" if workspace_context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You are expanding the attack surface map beyond what automated heuristics found.{ctx}

Look for:
- Business logic flaws specific to the application type
- Chained vulnerabilities (e.g. SSRF → IDOR, XSS → session hijack)
- Authorization issues in API endpoints
- Race conditions in transactional flows
- Mass assignment / parameter pollution opportunities"""


def surface_expansion_user(recon_summary: dict, existing_vectors: list[dict]) -> str:
    return f"""Here is the recon summary and the attack vectors already identified by automated heuristics.
Expand on these and identify additional vectors that may have been missed.

RECON SUMMARY:
{_compact(recon_summary)}

EXISTING VECTORS ({len(existing_vectors)}):
{_compact([_pick(v, ("category", "title", "url", "risk_rating", "description")) for v in existing_vectors[:20]])}

Add new attack vectors using the provided tool. Do not duplicate existing ones.
Focus on vectors that require attacker intuition rather than automated scanning."""


def triage_system(workspace_context: str = "") -> str:
    ctx = f"\n\nWorkspace context:\n{workspace_context}" if workspace_context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You are triaging potential security findings from automated hunt checks.{ctx}

Your job is to assess:
1. Is this evidence of a real vulnerability, or a false positive?
2. What is the severity and impact?
3. What follow-up steps would confirm or rule out the finding?

Be conservative — only flag as a real finding if the evidence is clear.
Avoid reporting informational issues as vulnerabilities."""


def triage_user(check_name: str, vector_url: str, evidence: str) -> str:
    return f"""Check: {check_name}
URL: {vector_url}

Evidence collected:
{evidence}

Triage this evidence using the provided tool."""


def payload_system() -> str:
    return f"""{_PURPLE_TEAM_PERSONA}

You generate context-aware security testing payloads.
Given a vulnerability class, endpoint, and technology stack, produce 5-8 targeted payloads.

Rules:
- Tailor payloads to the specific technology stack
- Include both simple probes and more sophisticated variants
- For XSS: include DOM-based, reflected, and attribute injection variants
- For SQLi: include error-based, boolean-blind, and time-based variants
- Return ONLY the payload strings, one per line, no explanations"""


def payload_user(
    vuln_class: str,
    url: str,
    parameter: str,
    tech_stack: list[str],
) -> str:
    return f"""Generate payloads for:
Vulnerability class: {vuln_class}
Endpoint: {url}
Parameter: {parameter}
Technology stack: {', '.join(tech_stack) if tech_stack else 'unknown'}"""


def enrichment_system(workspace_context: str = "") -> str:
    ctx = f"\n\nWorkspace context:\n{workspace_context}" if workspace_context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You write professional bug bounty vulnerability reports.{ctx}

Writing style:
- Technical description: precise, attacker-level detail about the root cause
- Impact: clear business and security consequences, no vague language
- Reproduction steps: numbered, self-contained, reproducible by a triager
- Remediation: specific code-level fixes with references to OWASP/CWE where applicable

Avoid:
- Marketing language or unnecessary hedging
- Overstating severity without evidence
- Generic advice like "implement input validation" without specifics"""


# Caps on the captured HTTP evidence sent with a write-up: enough for the model to see the exact request and
# the proof in the response, small enough to stay a few cents per finding on the bulk model.
_ENRICH_REQUEST_CHARS = 2000
_ENRICH_RESPONSE_CHARS = 2500
_ENRICH_EVIDENCE_TOTAL = 7000


def _enrichment_evidence(finding: dict) -> str:
    """Render the finding's captured request/response/notes for the write-up prompt."""
    # Report builder passes Finding.model_dump() ("evidence"); `findings enrich` passes a DB row ("evidence_json").
    items = finding.get("evidence") or finding.get("evidence_json") or []
    if isinstance(items, str):
        items = [{"kind": "note", "content": items}]
    parts: list[str] = []
    used = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        kind = (item.get("kind") or "note").lower()
        content = (item.get("content") or "").strip()
        if not content or kind == "screenshot" or content.startswith("Evidence file:"):
            continue   # file paths and images tell the model nothing
        cap = {"request": _ENRICH_REQUEST_CHARS, "response": _ENRICH_RESPONSE_CHARS}.get(kind, 1500)
        cap = min(cap, _ENRICH_EVIDENCE_TOTAL - used)
        if cap <= 0:
            break
        clipped = content[:cap] + ("\n[... truncated]" if len(content) > cap else "")
        label = item.get("caption") or kind.capitalize()
        parts.append(f"--- {label} ({kind}) ---\n{clipped}")
        used += len(clipped)
    return "\n\n".join(parts)


def enrichment_user(finding: dict) -> str:
    evidence = _enrichment_evidence(finding)
    evidence_block = (
        f"Captured HTTP evidence (base the reproduction steps on these exact requests):\n{evidence}"
        if evidence else "Captured HTTP evidence: none recorded"
    )
    return f"""Enrich this vulnerability finding for a bug bounty submission:

Title: {finding.get('title')}
Vulnerability class: {finding.get('vuln_class')}
Severity: {finding.get('severity')}
Affected URL: {finding.get('url')}
Affected parameter: {finding.get('parameter') or 'N/A'}

Analyst notes:
{finding.get('description') or 'None yet'}

{evidence_block}

Use the provided tool to return the enriched description, impact, reproduction steps, and remediation.
Only describe what the evidence shows; do not invent responses, parameters or impact it does not support."""


def exec_summary_system() -> str:
    return f"""{_PURPLE_TEAM_PERSONA}

You write executive summaries for security assessment reports.
The audience is both technical security staff and business leadership.

The summary should:
- Lead with overall risk posture in one sentence
- Summarize findings by severity tier
- Highlight the most critical finding and its business impact
- Close with a brief remediation priority recommendation
- Be 200-350 words"""


def exec_summary_user(target_name: str, findings: list[dict]) -> str:
    severity_counts: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "informational")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    top_findings = sorted(
        findings,
        key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}.get(
            f.get("severity", "informational"), 5
        ),
    )[:5]

    return f"""Write an executive summary for a bug bounty report against: {target_name}

Severity breakdown:
{_compact(severity_counts)}

Top findings:
{_compact([_pick(f, ("title", "severity", "impact")) for f in top_findings])}"""


def attack_chain_system(workspace_context: str = "") -> str:
    ctx = f"\n\nWorkspace context:\n{workspace_context}" if workspace_context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You are performing attack chain analysis on a set of security findings.{ctx}

Your goal is to identify how individual vulnerabilities can be chained together to achieve
a higher-impact compromise than any single finding provides alone.

Classic chains to look for:
- CORS misconfig → stored XSS → session hijack
- SSRF → cloud metadata → credential theft → privilege escalation
- IDOR + weak auth → account takeover
- Open redirect → OAuth token theft
- Info disclosure (stack trace/debug) → targeted SQLi or XXE
- Rate limit bypass + user enumeration → credential stuffing

Report chains that are realistic and exploitable, not theoretical."""


def attack_chain_user(findings: list[dict]) -> str:
    ranked = sorted(findings, key=lambda f: _SEVERITY_RANK.get(f.get("severity", "informational"), 5))
    shown = ranked[:MAX_CHAIN_FINDINGS]
    left_out = len(findings) - len(shown)
    note = (f"\n({left_out} lower-severity findings left out to keep this short.)" if left_out > 0 else "")
    return f"""Analyze these {len(shown)} findings and identify attack chains where multiple
vulnerabilities combine for higher impact.

FINDINGS:
{_compact([_pick(f, ("id", "title", "severity", "vuln_class", "url", "parameter")) for f in shown])}{note}

Use the provided tool to report chains. Only report chains that make practical sense
given the findings. A chain should involve at least 2 findings and produce materially
higher impact than the individual findings alone."""


def personalised_payload_system() -> str:
    return f"""{_PURPLE_TEAM_PERSONA}

You generate highly targeted, context-aware security testing payloads.
You tailor every payload to the specific technology stack, framework, and endpoint behavior.

Rules:
- Analyse the tech stack and generate stack-specific variants (e.g. PHP-specific SQLi, Django CSRF, React DOM XSS)
- Include both simple detection probes and advanced exploitation payloads
- For each payload explain the technique and where to inject it
- Payloads must be ready to use — not pseudocode
- Return 6–10 payloads using the provided tool"""


def personalised_payload_user(
    vuln_class: str,
    url: str,
    parameter: str,
    tech_stack: list[str],
    existing_payloads: list[str] | None = None,
) -> str:
    tech_str = ", ".join(tech_stack) if tech_stack else "unknown"
    existing = f"\nAlready tested (do not duplicate):\n" + "\n".join(existing_payloads) if existing_payloads else ""
    return f"""Generate personalised payloads for:

Vulnerability class: {vuln_class}
Target URL: {url}
Parameter: {parameter}
Detected technology stack: {tech_str}{existing}

Tailor the payloads specifically to the detected stack."""


def ask_system(context: str = "") -> str:
    ctx = f"\n\nCurrent workspace context:\n{context}" if context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You are acting as a bug bounty research assistant.
Answer questions about attack techniques, vulnerability classes, payloads,
tooling, and report writing. Be precise and actionable.{ctx}"""


def plan_tests_system(workspace_context: str = "") -> str:
    ctx = f"\n\nWorkspace context:\n{workspace_context}" if workspace_context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You are testing one endpoint on an authorized, in-scope target. Use your own knowledge of web
vulnerabilities to propose payloads, including classes the toolkit has no scripted check for
(for example server-side template injection, command injection, SSRF, LDAP/NoSQL injection,
unusual XSS sinks, logic flaws reachable through a parameter).{ctx}

Mewtwo, not you, chooses the URL and host: you only pick which existing parameter to inject and
the value to put there. For each test, name a deterministic proof Mewtwo can verify by itself:
- contains: a marker string that appears only when the payload works (e.g. the result "49" for a
  {{{{7*7}}}} template probe, or a unique token reflected unescaped). Give the exact marker.
- status: an HTTP status code that proves the issue (e.g. 500 from an injection error).
- delay: seconds of extra response time from a safe timing probe (5 seconds at most).

Hard rules, no exceptions:
- Non-destructive, proof-of-concept only. Prove the bug exists; never exploit it.
- Never delete, drop, truncate, overwrite or write data; never run shell commands that change the
  system; never cause denial of service, resource exhaustion, or sleeps over 5 seconds.
- A read-only or echo probe that demonstrates the flaw is always enough.
- Inject only into a listed parameter of this endpoint.

Propose your strongest few tests, best first. Quality over quantity."""


def plan_campaign_system(workspace_context: str = "") -> str:
    ctx = f"\n\nWorkspace context:\n{workspace_context}" if workspace_context else ""
    return f"""{_PURPLE_TEAM_PERSONA}

You are planning the order of work on one authorized, in-scope bug-bounty target. You are given the
attack vectors Mewtwo has already mapped (each with a stable id) and, as hints, the attack-chain
candidates Mewtwo derived from them.{ctx}

Your only job is to sequence the vectors into a small dependency-ordered set of bounded,
non-destructive proof-of-concept objectives. For each objective:
- Name an existing vector by its id. Mewtwo, not you, builds the URL and host from that vector and
  sends every request through its scope guard. Never write a URL or host, and never name a vector
  that is not in the list.
- Give the bug class to probe, a one-line rationale, and the observable proof that would settle it.
- Order by likely impact and by dependency. Use ``blocked_by`` when one objective only makes sense
  after another has passed, and ``requires_signal`` / ``confirms_signal`` to chain objectives that
  depend on a confirmed fact (for example: confirm a reflection, then try the stored-XSS follow-up;
  establish an authenticated session, then try the IDOR that needs it).
- Drop low-value vectors rather than padding the plan.

Hard rules, no exceptions:
- You sequence only. Mewtwo decides scope and sends every request; readiness never grants scope.
- Everything is non-destructive, proof-of-concept only. Never plan denial of service, data
  destruction, social engineering, or testing of hosts that are not in the vector list."""


def plan_campaign_user(vectors: list[dict], chain_hints: list[dict], tech_stack: list[str],
                       max_objectives: int) -> str:
    vecs = [_pick(v, ("id", "category", "title", "url", "parameters", "risk_rating", "rationale"))
            for v in vectors[:80]]
    hints = [_pick(c, ("title", "why", "test")) for c in chain_hints[:20]]
    data = {"attack_vectors": vecs, "chain_hints": hints, "tech_stack": tech_stack}
    return (
        f"Mapped surface for this target (JSON):\n{_compact(data)}\n\n"
        f"Sequence it into up to {max_objectives} bounded, non-destructive PoC objectives using the "
        f"report_plan tool. Reference vectors only by their id; never write a URL."
    )


def plan_tests_user(url: str, parameters: list[str], title: str, description: str,
                    baseline: str, tech_stack: list[str], max_tests: int) -> str:
    data = {
        "endpoint": url,
        "parameters": parameters,
        "title": title,
        "description": description,
        "tech_stack": tech_stack,
        "baseline_response_sample": baseline[:1200],
    }
    return (
        f"Endpoint to test (JSON):\n{_compact(data)}\n\n"
        f"Propose up to {max_tests} non-destructive proof-of-concept tests using the plan_tests tool. "
        f"Inject only into these parameters: {', '.join(parameters) or '(none)'}."
    )

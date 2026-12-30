"""AI-driven exploration — the third hunt mode.

Mode 1 is rule-based (`hunt run --no-ai`). Mode 2 adds AI triage and write-ups on top of the scripted
checks (`hunt run`). This module is mode 3: the AI uses its own knowledge of web vulnerabilities to
propose payloads for a parameter — including classes Mewtwo has no scripted check for — and Mewtwo
tests each one itself.

Two limits never move, and the toolkit enforces them, not the model:
- Scope guard: every request still goes through ``guard.client``. The model picks a parameter and a
  value; Mewtwo builds the URL from the vector's own host and path, so the guard can refuse anything
  out of scope exactly as it does for the scripted checks.
- Non-destructive, rate-limited proof of concept: a payload that matches the destructive denylist is
  dropped before it is ever sent, payloads and timing probes are capped, and the shared rate limiter
  spaces every request.
"""

from __future__ import annotations

import asyncio

import re
import time
from typing import TYPE_CHECKING
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import httpx

from ... import config, guard
from ...db import get_db
from ...models.finding import Finding, Severity, FindingStatus, Evidence
from ...models.surface import AttackVector, VectorCategory
from ...storage.findings import FindingRepository
from ...storage.plan import PlanRepository
from ...storage.surface import SurfaceRepository
from ...utils.console import console, info, success, warn
from ..plan import graph as plan_graph

# A payload is dropped before it is sent if it matches any of these. They cover data destruction,
# system changes and denial of service — the things a proof of concept must never do.
_DESTRUCTIVE = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bdrop\s+(table|database|schema|collection)\b",
        r"\bdelete\s+from\b",
        r"\btruncate\b",
        r"\bupdate\s+.+\bset\b",
        r"\binsert\s+into\b",
        r"\balter\s+(table|database)\b",
        r"\bshutdown\b",
        r"\bdrop\s+database\b",
        r"\brm\s+-[rf]",
        r"\bmkfs\b",
        r"\b(reboot|poweroff|halt|init\s+0)\b",
        r"\bformat\s+[a-z]:",
        r":\(\)\s*\{",                 # fork bomb
        r">\s*/dev/sd",
        r"\bdd\s+if=",
        r"\bchmod\s+-R\b",
        r"\bchown\s+-R\b",
        r"\bwget\b|\bcurl\b.*\|\s*(sh|bash)",
    )
]

MAX_PAYLOAD_LEN = 2000
MAX_DELAY_SECONDS = 5.0
_BENIGN = "mewtwoPROBE"

# An objective is worked by the cross-account id-swap probe (not AI payloads) when its vector is an
# authorization surface or its bug class names broken access control / BOLA / IDOR.
_ACCESS_CONTROL = re.compile(r"idor|bola|broken[\s_-]*access|object[\s_-]*level|authoriz|authz", re.I)

if TYPE_CHECKING:  # pragma: no cover
    import httpx


def _is_access_control(vector: AttackVector, bug_class: str) -> bool:
    return (vector.category == VectorCategory.AUTHORIZATION
            or bool(_ACCESS_CONTROL.search(bug_class or "")))


def _is_destructive(payload: str) -> bool:
    return any(rx.search(payload) for rx in _DESTRUCTIVE)


def _build_url(base_url: str, params: list[str], target: str, value: str) -> str:
    """URL with every listed parameter benign and `target` set to `value`. The host and path come from
    the vector, never from the model, so the scope guard sees the vector's own origin."""
    parts = urlsplit(base_url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    for p in params:
        query.setdefault(p, _BENIGN)
    query[target] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


async def _get(http: httpx.AsyncClient, url: str) -> tuple[int, str, float]:
    """One scope-checked GET. Returns (status, body, elapsed_seconds). (-1, "", 0) if the guard blocked it."""
    start = time.perf_counter()
    try:
        resp = await http.get(url)
    except guard.OutOfScopeError:
        raise
    except Exception as e:  # noqa: BLE001
        warn(f"    request failed: {e}")
        return -1, "", 0.0
    return resp.status_code, resp.text, time.perf_counter() - start


def _severity(value: str | None) -> Severity:
    try:
        return Severity((value or "medium").lower())
    except ValueError:
        return Severity.MEDIUM


async def run_explore(
    target_id: str,
    db_path: Path,
    ai,
    evidence_dir: Path | None = None,
    max_vectors: int = 20,
    max_tests: int = 4,
    vector_id: str | None = None,
    auth=None,
    swap_accounts: list[str] | None = None,
) -> list[Finding]:
    """Plan AI tests per vector, validate them, send them through the guard, and save proven findings.

    ``auth`` is an optional ``ScopedAuth``: when given, the baseline and every test request carry the
    authenticated session (host-bound, and still scope-checked), so vectors behind the login can be
    exercised and the session is refreshed if it expires mid-run.

    ``swap_accounts`` (two or more auth-profile / authz-identity names) turns on the cross-account
    id-swap probe: an authorization objective in the plan is worked by that probe (each account tries
    to read the others' registered objects, read-only) instead of the AI payload explorer, and a flat
    pass runs when there is no plan. The probe still goes through the guard and only sends safe GETs."""
    db = get_db(db_path)
    surf = SurfaceRepository(db)
    findings_repo = FindingRepository(db)

    if vector_id:
        rows = list(db["attack_vectors"].rows_where(
            "id LIKE ? AND target_id = ?", [f"{vector_id}%", target_id]
        ))
    else:
        rows = surf.for_target(target_id)

    import json as _json

    def _params(r: dict) -> list[str]:
        if r.get("parameters") is not None:
            return r["parameters"] or []
        return _json.loads(r.get("parameters_json") or "[]") or []

    # Only vectors with at least one parameter to inject into.
    param_vectors = [AttackVector(
        id=r["id"], target_id=r["target_id"], category=VectorCategory(r["category"]),
        title=r["title"], description=r.get("description", ""), url=r["url"],
        parameters=_params(r), risk_rating=r.get("risk_rating", "medium"),
    ) for r in rows]
    param_vectors = [v for v in param_vectors if v.parameters]
    vectors = param_vectors[:max_vectors]
    by_id = {v.id: v for v in param_vectors}   # for plan mode: resolve an objective's vector by id

    if not vectors:
        info("No attack vectors with parameters to explore.")
        return []

    tech_stack: list[str] = []
    try:
        from ...storage.recon import ReconRepository
        tech_stack = [t["name"] for t in ReconRepository(db).techs_for(target_id)]
    except Exception:
        pass

    dry = guard.policy().dry_run
    info(f"Exploring {len(vectors)} vector(s) with AI-generated tests"
         + (" [dry-run: nothing will be sent]" if dry else ""))

    # Plan mode: when a committed plan exists, drive the ready frontier in priority order instead of
    # looping vectors flat. A --vector-id filter or --dry-run keeps the flat path. Either way, every
    # request still goes through _explore_one_vector → the guard, the denylist and the caps.
    objectives = [] if (vector_id or dry) else PlanRepository(db).for_target(target_id)

    # The id-swap probe needs its own per-account sessions (one credential each), so log the swap
    # accounts in once here and reuse them. Dry-run and a --vector-id filter keep it off.
    swap_auths: dict[str, httpx.Auth] = {}
    if swap_accounts and not dry and not vector_id:
        from ..authz import idswap
        swap_auths = await idswap.acquire_accounts(db, target_id, list(swap_accounts))
        if len(swap_auths) < 2:
            warn("id-swap: fewer than two accounts could be authenticated; BOLA checks are off.")
            swap_auths = {}

    all_findings: list[Finding] = []

    async with guard.client(timeout=20.0, auth=auth) as http:
        if objectives:
            info(f"Driving explore from the committed plan ({len(objectives)} objective(s)); "
                 "working the ready frontier in priority order.")
            all_findings = await _explore_from_plan(
                target_id, db_path, http, ai, findings_repo, evidence_dir, by_id,
                tech_stack, max_vectors, max_tests, swap_auths,
            )
        else:
            for vector in vectors:
                console.print(f"\n[dim]Vector:[/dim] {vector.title[:60]}  [dim]{vector.parameters}[/dim]")
                if dry:
                    console.print("  [dim][dry-run] would plan and test this endpoint[/dim]")
                    continue
                fs, _ = await _explore_one_vector(
                    vector, http, ai, target_id, db_path, findings_repo,
                    evidence_dir, tech_stack, max_tests,
                )
                all_findings.extend(fs)

    # No plan to hang the BOLA objective on: run a flat id-swap pass over the registered objects.
    if swap_auths and not objectives:
        from ..authz import idswap
        counts, fs = await idswap.cross_check_objects(
            db, target_id, swap_auths, findings_repo=findings_repo)
        if counts["objects"]:
            info(f"id-swap: checked {counts['objects']} object(s), {counts['findings']} BOLA finding(s).")
        all_findings.extend(fs)

    success(f"Explore complete: {len(all_findings)} finding(s) from AI-generated tests"
            + (" + id-swap probe" if swap_auths else ""))
    return all_findings


async def _explore_one_vector(vector, http, ai, target_id, db_path, findings_repo,
                              evidence_dir, tech_stack, max_tests) -> tuple[list[Finding], str]:
    """Test one vector end to end and return (findings, outcome).

    outcome is 'blocked' when the scope guard or a request error stops the baseline (it never becomes
    a finding), 'finding' when at least one test proved out, else 'no-finding'. Every request here
    goes through ``http`` (the guarded client), and _run_one_test enforces the denylist and caps."""
    base_url = _build_url(vector.url, vector.parameters, vector.parameters[0], _BENIGN)
    try:
        b_status, b_body, b_elapsed = await _get(http, base_url)
    except guard.OutOfScopeError:
        warn("  baseline blocked by scope guard; skipping vector")
        return [], "blocked"
    if b_status < 0:
        return [], "blocked"

    tests = await asyncio.to_thread(ai.plan_tests,
        url=vector.url, parameters=vector.parameters, title=vector.title,
        description=vector.description, baseline=b_body, tech_stack=tech_stack,
        max_tests=max_tests, db_path=db_path,
    )
    if not tests:
        console.print("  [dim]No tests proposed[/dim]")
        return [], "no-finding"

    found: list[Finding] = []
    for test in tests[:max_tests]:
        finding = await _run_one_test(
            test, vector, http, ai, target_id, db_path,
            findings_repo, evidence_dir, (b_status, b_body, b_elapsed),
        )
        if finding:
            found.append(finding)
    return found, ("finding" if found else "no-finding")


async def _explore_from_plan(target_id, db_path, http, ai, findings_repo, evidence_dir,
                             by_id, tech_stack, max_vectors, max_tests,
                             swap_auths: dict | None = None) -> list[Finding]:
    """Work the plan's ready frontier, one objective at a time, re-reading the frontier after each.

    Each objective resolves to its own AttackVector by id — the plan never carries a URL, so Mewtwo
    builds the request from the vector's own host and path and the guard sees the vector's origin.
    An authorization objective is worked by the cross-account id-swap probe when swap accounts are
    configured; every other objective by the AI-payload explorer. The objective's outcome (finding /
    no-finding / blocked) is persisted, so a confirmed finding unblocks dependents on the next pass.
    ``max_vectors`` bounds how many objectives one run works."""
    plan_repo = PlanRepository(get_db(db_path))
    all_findings: list[Finding] = []
    worked = 0
    while worked < max_vectors:
        objectives = plan_repo.for_target(target_id)
        frontier = plan_graph.ready_frontier(objectives)
        if not frontier:
            break
        obj = frontier[0]
        vector = by_id.get(obj.vector_id)

        use_swap = bool(swap_auths) and len(swap_auths or {}) >= 2 and vector is not None \
            and _is_access_control(vector, obj.bug_class)

        if vector is None and not use_swap:
            warn(f"  objective '{obj.title[:50]}' names vector {obj.vector_id} with no testable "
                 "parameters; marking blocked")
            obj.status, obj.outcome = "blocked", "blocked"
            plan_repo.upsert(obj)
            worked += 1
            continue

        console.print(f"\n[dim]Objective [{obj.priority}]:[/dim] {obj.title[:58]}  "
                      f"[dim]{obj.bug_class} · "
                      f"{'id-swap' if use_swap else vector.parameters}[/dim]")

        if use_swap:
            from ..authz import idswap
            fs, outcome, counts = await idswap.probe_vector(
                get_db(db_path), target_id, vector, swap_auths, findings_repo=findings_repo)
            if outcome == "blocked":
                console.print(f"  [dim]id-swap: {counts.get('note', 'no objects to swap')}[/dim]")
        else:
            fs, outcome = await _explore_one_vector(
                vector, http, ai, target_id, db_path, findings_repo,
                evidence_dir, tech_stack, max_tests,
            )
        obj.status = "blocked" if outcome == "blocked" else "passed"
        obj.outcome = outcome
        if outcome == "finding":
            obj.signals = sorted(set(obj.signals) | set(obj.confirms_signal))
        plan_repo.upsert(obj)
        all_findings.extend(fs)
        worked += 1
    return all_findings


async def _run_one_test(test, vector, http, ai, target_id, db_path, findings_repo,
                        evidence_dir, baseline) -> Finding | None:
    b_status, b_body, b_elapsed = baseline
    param = str(test.get("parameter") or "")
    payload = str(test.get("payload") or "")
    vuln_class = str(test.get("vuln_class") or "Unknown").strip() or "Unknown"
    proof_type = str(test.get("proof_type") or "contains")
    proof_value = str(test.get("proof_value") or "")

    # Mewtwo-side validation — the model's choices never bypass these.
    if param not in vector.parameters:
        warn(f"    skip {vuln_class}: parameter '{param}' is not on this endpoint")
        return None
    if not payload or len(payload) > MAX_PAYLOAD_LEN:
        warn(f"    skip {vuln_class}: payload empty or over {MAX_PAYLOAD_LEN} chars")
        return None
    if _is_destructive(payload):
        warn(f"    drop {vuln_class}: payload looks destructive, not sending")
        return None

    url = _build_url(vector.url, vector.parameters, param, payload)
    try:
        status, body, elapsed = await _get(http, url)
    except guard.OutOfScopeError:
        warn("    blocked by scope guard")
        return None
    if status < 0:
        return None

    if proof_type == "delay":
        proven, detail = await _check_delay(proof_value, b_elapsed, elapsed, http, url)
    else:
        proven, detail = _check_proof(proof_type, proof_value, b_status, b_body, status, body)
    if not proven:
        console.print(f"  [dim]{vuln_class}: not proven[/dim]")
        return None

    console.print(f"  [yellow]→ proof[/yellow] {vuln_class} via {param}  [dim]{detail}[/dim]")

    evidence = (
        f"Payload in `{param}`: {payload}\n"
        f"Proof: {detail}\n"
        f"Baseline status {b_status}, test status {status}\n\n"
        f"Response sample:\n{body[:1500]}"
    )
    # The AI call blocks, so it runs in a worker thread and the event loop (and dashboard) keep going.
    triage = await asyncio.to_thread(ai.triage_finding, check_name=f"AI test: {vuln_class}",
                                     vector_url=url, evidence=evidence, db_path=db_path)
    if not triage.get("is_finding"):
        console.print(f"  [dim]{vuln_class}: triage did not confirm[/dim]")
        return None

    finding = Finding(
        target_id=target_id,
        title=f"[AI test] {triage.get('title') or vuln_class}",
        vuln_class=triage.get("vuln_class") or vuln_class,
        severity=_severity(triage.get("severity")),
        status=FindingStatus.DRAFT,
        url=url,
        parameter=param,
        description=(test.get("why") or "") + (f"\n\n{triage.get('reason')}" if triage.get("reason") else ""),
        ai_generated=True,
    )
    raw_request = f"GET {url}"
    raw_response = f"HTTP {status}\n\n{body[:4000]}"
    finding.evidence.append(Evidence(kind="request", content=raw_request, caption="Request"))
    finding.evidence.append(Evidence(kind="response", content=raw_response, caption="Response"))
    if evidence_dir:
        from ...utils.evidence import save_evidence
        ev_path = save_evidence(evidence_dir=evidence_dir, finding_id=finding.id,
                                label=f"ai-{vuln_class}", raw_request=raw_request, raw_response=raw_response)
        finding.evidence.append(Evidence(kind="note", content=f"Evidence file: {ev_path}"))
    findings_repo.upsert(finding)
    return finding


def _check_proof(proof_type, proof_value, b_status, b_body, status, body) -> tuple[bool, str]:
    """Deterministic proof for contains/status. A marker must be new vs the baseline; a status must differ."""
    if proof_type == "contains":
        marker = proof_value
        if marker and marker in body and marker not in b_body:
            return True, f"marker '{marker[:40]}' appeared (absent in baseline)"
        return False, ""
    if proof_type == "status":
        try:
            want = int(proof_value)
        except ValueError:
            return False, ""
        if status == want and status != b_status:
            return True, f"status {status} (baseline {b_status})"
        return False, ""
    return False, ""


async def _check_delay(proof_value, b_elapsed, elapsed, http, url) -> tuple[bool, str]:
    """A timing probe is proven only if the extra delay shows up twice, to rule out one slow response.
    The requested delay is capped at MAX_DELAY_SECONDS; the second request also goes through the guard."""
    try:
        want = min(float(proof_value), MAX_DELAY_SECONDS)
    except ValueError:
        return False, ""
    if want <= 0:
        return False, ""
    if elapsed - b_elapsed < want:
        return False, ""
    try:
        _s, _b, elapsed2 = await _get(http, url)
    except guard.OutOfScopeError:
        return False, ""
    if elapsed2 - b_elapsed >= want:
        return True, f"response delayed ~{elapsed - b_elapsed:.1f}s, confirmed on repeat (baseline {b_elapsed:.1f}s)"
    return False, ""

"""Report studio (v1.0): turn a finding into a report you'd be proud to submit, by hand.

Mewtwo never submits for you. It drafts the report from saved evidence (with a ready-to-run curl), reproduces the
finding through the scope guard, and holds a pre-submit checklist that must be fully green before `report submit`
prints the final text for you to paste into the platform's form.
"""

from __future__ import annotations

import difflib
import json
import shlex
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from ... import guard
from ...models.finding import Finding

HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}
AUTH_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "x-access-token"}
MANUAL_ITEMS = {
    "dup_searched": "Searched for duplicates (program's disclosed reports, hacktivity, changelog, writeups)",
    "verified_by_hand": "Reproduced by hand in a browser/Burp and understood the root cause",
}

# Human-readable Bugcrowd VRT categories. Pick the exact VRT entry in the submission form.
VRT_HINTS = {
    "xss": "Cross-Site Scripting (XSS) > Reflected",
    "sqli": "Server Security Misconfiguration / SQL Injection",
    "sql": "SQL Injection",
    "ssrf": "Server-Side Request Forgery (SSRF)",
    "idor": "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
    "broken authentication": "Broken Authentication and Session Management",
    "path traversal": "Server Security Misconfiguration > Path Traversal",
    "open redirect": "Unvalidated Redirects and Forwards > Open Redirect",
    "cors": "Server Security Misconfiguration > CORS",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- raw HTTP parsing

def parse_raw_request(raw: str, fallback_url: str) -> dict | None:
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = [line for line in head.split("\n") if line.strip()]
    if not lines or len(lines[0].split(" ")) < 2:
        return None
    method, target = lines[0].split(" ")[:2]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    fb = urlparse(fallback_url)
    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = next((v for k, v in headers.items() if k.lower() == "host"), fb.netloc)
        url = f"{fb.scheme or 'https'}://{host}{target}"
    return {"method": method.upper(), "url": url, "headers": headers, "body": body.strip("\n")}


def parse_raw_response(raw: str) -> dict | None:
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    parts = lines[0].split(" ") if lines else []
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {"status": int(parts[1]), "headers": headers, "body": body}


def evidence_pair(finding: Finding) -> tuple[dict | None, dict | None]:
    """The last saved request and the response saved right after it."""
    ev = finding.evidence
    for i in range(len(ev) - 1, -1, -1):
        if ev[i].kind == "request" and ev[i].content.strip():
            req = parse_raw_request(ev[i].content, finding.url)
            resp = next((parse_raw_response(e.content) for e in ev[i + 1:] if e.kind == "response"), None)
            return req, resp
    return None, None


def curl_command(req: dict, keep_auth: bool = False) -> str:
    parts = ["curl", "-i", "-s", "-X", req["method"], shlex.quote(req["url"])]
    for k, v in req["headers"].items():
        if k.lower() in HOP_HEADERS:
            continue
        if k.lower() in AUTH_HEADERS and not keep_auth:
            v = f"<{k.upper().replace('-', '_')}_OF_TEST_ACCOUNT>"
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    if req["body"]:
        parts += ["--data-raw", shlex.quote(req["body"])]
    return " ".join(parts)


# --------------------------------------------------------------------------- reproduction

def same_result(expected: dict, status: int, headers: dict, body: str) -> tuple[bool, str]:
    if status != expected["status"]:
        return False, f"HTTP {status}, evidence had {expected['status']}"
    if 300 <= status < 400:
        a, b = expected["headers"].get("location", ""), headers.get("location", "")
        return (a == b, f"Location {'matches' if a == b else 'differs'}: {b}")
    want = expected["body"]
    if not want.strip():
        return True, f"HTTP {status}"
    got = body[: len(want)]
    ratio = difflib.SequenceMatcher(None, want[:20000], got[:20000]).quick_ratio()
    return ratio >= 0.9, f"HTTP {status}, body {ratio:.0%} similar to evidence"


async def reproduce(db, finding: Finding) -> dict:
    """Replay the saved request once through the scope guard and compare with the saved response."""
    req, expected = evidence_pair(finding)
    if not req or not expected:
        return {"reproduced": False, "detail": "no saved request/response evidence to replay", "status": 0}
    headers = {k: v for k, v in req["headers"].items() if k.lower() not in HOP_HEADERS}
    status, detail, raw = 0, "", ""
    try:
        async with guard.client(follow_redirects=False) as http:
            resp = await http.request(req["method"], req["url"], headers=headers, content=req["body"] or None)
        status, raw = resp.status_code, resp.text[:4000]
        if resp.headers.get("x-mewtwo-dry-run"):
            ok, detail = False, "dry-run: nothing was sent"
        else:
            ok, detail = same_result(expected, resp.status_code, {k.lower(): v for k, v in resp.headers.items()},
                                     resp.text)
    except guard.OutOfScopeError as e:
        ok, detail = False, f"blocked by scope guard: {e}"
    except Exception as e:
        ok, detail = False, f"{type(e).__name__}: {e}"
    db["repro_runs"].insert({"id": str(uuid.uuid4()), "finding_id": finding.id, "run_at": _now(), "status": status,
                             "reproduced": int(ok), "detail": detail, "raw_response": raw}, pk="id")
    return {"reproduced": ok, "detail": detail, "status": status}


# --------------------------------------------------------------------------- checklist

def tick(db, finding_id: str, item: str, note: str = "") -> None:
    if item not in MANUAL_ITEMS:
        raise ValueError(f"item must be one of {sorted(MANUAL_ITEMS)}")
    db["report_checks"].upsert({"id": f"{finding_id}:{item}", "finding_id": finding_id, "item": item,
                                "note": note, "at": _now()}, pk="id")


def untick(db, finding_id: str, item: str) -> None:
    db["report_checks"].delete_where("id = ?", [f"{finding_id}:{item}"])


def checklist(db, finding: Finding) -> list[dict]:
    """Every item must be ok before submit. Automatic items are re-evaluated every time."""
    out = []
    fid = finding.id[:8]

    def add(item, ok, detail):
        out.append({"item": item, "ok": bool(ok), "detail": detail.replace(" ID ", f" {fid} ")})

    allowed = guard.policy().scope.allows(finding.url)
    add("in_scope", allowed, "scope rules allow this URL" if allowed else f"{finding.url} is not in scope")

    excluded = []
    prog = list(db["program"].rows_where("target_id = ?", [finding.target_id])) if "program" in db.table_names() else []
    if prog:
        excluded = json.loads(prog[0].get("excluded_vulns") or "[]")
    hit = [x for x in excluded if x.lower() in (finding.vuln_class + " " + finding.title).lower()]
    add("eligible", not hit, f"program excludes: {', '.join(hit)}" if hit else "not in the program's excluded list")

    runs = [dict(r) for r in db["repro_runs"].rows_where("finding_id = ?", [finding.id], order_by="run_at")]
    good = sum(r["reproduced"] for r in runs)
    last_bad = runs and not runs[-1]["reproduced"]
    add("reproduced_twice", good >= 2 and not last_bad,
        f"{good} successful of {len(runs)} run(s)" + (" — last run failed" if last_bad else "")
        + ("" if good >= 2 else ". Run: mewtwo findings reproduce ID --times 2"))

    add("confirmed", finding.status.value in ("confirmed", "reported"),
        f"status is {finding.status.value}" + ("" if finding.status.value != "draft"
                                               else ". Mark it: mewtwo findings status ID confirmed"))
    add("impact_written", len(finding.impact.strip()) >= 40,
        "impact explains who is affected and what an attacker gains" if len(finding.impact.strip()) >= 40
        else "write a real impact (40+ chars): mewtwo report impact ID \"...\"")

    ticks = {r["item"]: r for r in db["report_checks"].rows_where("finding_id = ?", [finding.id])}
    for item, label in MANUAL_ITEMS.items():
        t = ticks.get(item)
        add(item, t, (f"{label}: {t['note']}" if t and t["note"] else label)
            + ("" if t else f". Tick: mewtwo report check ID {item} --note \"...\""))
    return out


def ready(items: list[dict]) -> bool:
    return all(i["ok"] for i in items)


# --------------------------------------------------------------------------- drafts

def _vrt(finding: Finding) -> str:
    text = finding.vuln_class.lower()
    return next((v for k, v in VRT_HINTS.items() if k in text), "Other (pick the closest VRT entry)")


def draft(finding: Finding, platform: str, target_name: str = "", keep_auth: bool = False) -> str:
    req, resp = evidence_pair(finding)
    curl = curl_command(req, keep_auth) if req else ""
    steps = list(finding.reproduction_steps) or ([f"Send the request below and observe the response."] if curl else [])
    steps_md = "\n".join(f"{i}. {s}" for i, s in enumerate(steps, 1)) or "_Write the steps._"
    sev = finding.severity.value
    cvss = f" (CVSS {finding.cvss.score} `{finding.cvss.vector_string}`)" if finding.cvss and finding.cvss.score else ""
    poc = f"```bash\n{curl}\n```" if curl else "_No saved request. Attach your Burp request/response._"
    resp_md = ""
    if resp:
        resp_md = f"\n\nResponse (trimmed):\n\n```http\nHTTP/1.1 {resp['status']}\n{resp['body'][:1500]}\n```"
    refs = "\n".join(f"- {r}" for r in finding.references) or "- N/A"
    auth_note = "" if keep_auth else (
        "\n\n> Session values are replaced with placeholders. Use the test accounts listed above.")
    impact = finding.impact.strip() or "_Write the impact: who is affected, what an attacker gains, preconditions._"
    fix = finding.remediation.strip() or "_Suggest a fix (optional but appreciated)._"

    if platform in ("hackerone", "h1"):
        return f"""# {finding.title}

**Weakness:** {finding.vuln_class} · **Severity:** {sev}{cvss}
**Asset:** {urlparse(finding.url).netloc}

## Summary

{finding.description.strip() or '_One paragraph: what is broken, where, and why it matters._'}

## Steps To Reproduce

{steps_md}

{poc}{resp_md}{auth_note}

## Impact

{impact}

## Suggested fix

{fix}

## References

{refs}
"""
    return f"""**Summary title:** {finding.title}
**Target:** {urlparse(finding.url).netloc}
**VRT:** {_vrt(finding)} · **Suggested priority:** {sev}{cvss}
**URL / location:** {finding.url}{' · parameter `' + finding.parameter + '`' if finding.parameter else ''}

## Description

{finding.description.strip() or '_What is broken, where, and why it matters._'}

## Proof of concept / steps to reproduce

{steps_md}

{poc}{resp_md}{auth_note}

## Impact

{impact}

## Suggested fix

{fix}

## References

{refs}
"""

"""Authorization matrix (v0.5) — replay captured requests as other identities and diff the responses.

How it decides (Autorize-style, with an anonymous baseline):
  * The *owner* is whoever sent the captured request (the response we already have).
  * Each request is replayed as every registered session, plus an anonymous replay with no auth headers.
  * Verdicts per replay:
      denied    — 401/403, a redirect (usually to login), or 404 where the owner got 200
      same      — same status and the same data as the owner (JSON compared by value, HTML/text ~identical)
      different — anything else (e.g. the other user gets *their own* data)
  * If the anonymous replay is "same", the endpoint is public: nothing is reported for it.
  * A "same" for another user (or for anonymous on an endpoint the owner needed auth for) becomes a draft finding:
    IDOR / broken access control, with the owner's and the other identity's responses as evidence.

Safety: only GET/HEAD/OPTIONS are replayed unless the hunter passes `unsafe_methods=True`; every request goes through the
scope guard (scope, rate limit, headers, log, dry-run); use only test accounts you own.
"""

from __future__ import annotations

import difflib
import json
import uuid
from datetime import datetime, timezone

from ... import guard
from ...models.finding import Evidence, Finding, FindingStatus, Severity
from ...storage.findings import FindingRepository
from ...utils.evidence import format_request, format_response
from ..app.model import AUTH_HEADERS

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
HOP_HEADERS = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}


def compare(owner_status: int, owner_body: str, status: int, body: str) -> tuple[str, str]:
    """Verdict for one replay vs the owner's response."""
    if status in (401, 403) or 300 <= status < 400 or (status == 404 and owner_status == 200):
        return "denied", f"HTTP {status}"
    if status != owner_status:
        return "different", f"HTTP {status} vs owner {owner_status}"
    try:
        same = json.loads(owner_body) == json.loads(body)
        return ("same", "identical JSON") if same else ("different", "JSON differs")
    except (ValueError, TypeError):
        pass
    if owner_body == body:
        return "same", "identical body"
    ratio = difflib.SequenceMatcher(None, owner_body[:20000], body[:20000]).quick_ratio()
    if ratio >= 0.97 and len(owner_body) > 0:
        return "same", f"{ratio:.0%} similar body"
    return "different", f"{ratio:.0%} similar body"


def _replay_headers(original: dict, session_headers: dict) -> dict:
    keep = {k: v for k, v in original.items() if k.lower() not in AUTH_HEADERS | HOP_HEADERS}
    keep.update(session_headers)
    return keep


def sessions(db, target_id: str) -> list[dict]:
    return [
        {"name": r["name"], "headers": json.loads(r["headers_json"] or "{}")}
        for r in db["authz_sessions"].rows_where("target_id = ?", [target_id])
    ]


async def run_matrix(db, target_id: str, only_sessions: list[str] | None = None,
                     unsafe_methods: bool = False, limit: int = 500) -> dict:
    """Replay captured requests as each session + anonymous. Returns counts; stores results and draft findings."""
    sess = [s for s in sessions(db, target_id) if not only_sessions or s["name"] in only_sessions]
    sess.append({"name": "anonymous", "headers": {}})

    rows = list(db["traffic"].rows_where(
        "target_id = ? AND in_scope = 1 AND source != 'authz-replay' AND status > 0", [target_id]
    ))
    seen, todo = set(), []
    for r in rows:
        if r["method"] not in SAFE_METHODS and not unsafe_methods:
            continue
        key = (r["method"], r["url"], r["session"])
        if key in seen:
            continue
        seen.add(key)
        todo.append(r)
    todo = todo[:limit]

    run_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    counts = {"requests": len(todo), "same": 0, "denied": 0, "different": 0, "public": 0, "error": 0, "findings": 0}
    repo = FindingRepository(db)
    reported: set[tuple[str, str, str]] = set()

    async with guard.client(follow_redirects=False) as http:
        for r in todo:
            original = json.loads(r["req_headers_json"] or "{}")
            owner_had_auth = any(k.lower() in AUTH_HEADERS for k in original)
            results = {}
            for s in sess:
                if s["name"] == r["session"]:
                    continue  # don't replay as the owner
                headers = _replay_headers(original, s["headers"])
                try:
                    req = http.build_request(r["method"], r["url"], headers=headers,
                                             content=(r["req_body"] or None) if r["method"] not in SAFE_METHODS else None)
                    resp = await http.send(req)
                    body = resp.text
                    verdict, detail = compare(r["status"], r["resp_body"] or "", resp.status_code, body)
                    raw_req, raw_resp = format_request(req), format_response(resp)
                except guard.OutOfScopeError as e:
                    verdict, detail, raw_req, raw_resp, resp, body = "error", str(e), "", "", None, ""
                except Exception as e:  # network errors: record and continue
                    verdict, detail, raw_req, raw_resp, resp, body = "error", f"{type(e).__name__}: {e}", "", "", None, ""
                results[s["name"]] = (verdict, detail, raw_req, raw_resp, resp)

            public = results.get("anonymous", ("",))[0] == "same"
            for name, (verdict, detail, raw_req, raw_resp, resp) in results.items():
                if public and verdict == "same":
                    verdict, detail = "public", "anonymous gets the same response: public endpoint"
                counts[verdict] += 1
                db["authz_results"].insert({
                    "id": str(uuid.uuid4()), "target_id": target_id, "traffic_id": r["id"], "template": r["template"],
                    "method": r["method"], "url": r["url"], "owner": r["session"], "session": name,
                    "status": resp.status_code if resp is not None else 0,
                    "resp_len": len(resp.text) if resp is not None else 0, "verdict": verdict, "detail": detail,
                    "raw_request": raw_req, "raw_response": raw_resp, "run_at": run_at,
                }, pk="id")

                if verdict != "same" or (r["resp_len"] or 0) < 2:
                    continue
                if name == "anonymous" and not owner_had_auth:
                    continue
                key = (r["method"], r["template"], name)
                if key in reported:
                    continue
                reported.add(key)
                kind = "Missing authentication" if name == "anonymous" else "Broken access control / IDOR"
                owner = r["session"] or "the original user"
                f = Finding(
                    target_id=target_id,
                    title=f"{kind}: {name} gets {owner}'s response at {r['method']} {r['template']}",
                    vuln_class="IDOR" if name != "anonymous" else "Broken Authentication",
                    severity=Severity.HIGH,
                    status=FindingStatus.DRAFT,
                    url=r["url"],
                    description=(
                        f"Replaying {owner}'s request to `{r['url']}` as **{name}** returned the same data "
                        f"({detail}). Verify by hand that this data should not be visible to {name}."
                    ),
                    reproduction_steps=[
                        f"Log in as {owner} and request {r['method']} {r['url']} (owner's response saved).",
                        f"Send the same request with {name}'s session"
                        + (" (no auth headers)" if name == "anonymous" else "") + ".",
                        f"Compare: {name} receives {owner}'s data ({detail}).",
                    ],
                    evidence=[
                        Evidence(kind="response", content=(r["resp_body"] or "")[:3000], caption=f"Response as {owner} (captured)"),
                        Evidence(kind="request", content=raw_req, caption=f"Replayed request as {name}"),
                        Evidence(kind="response", content=raw_resp[:3000], caption=f"Response as {name}"),
                    ],
                    references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                                "https://cwe.mitre.org/data/definitions/639.html"],
                    tags=["authz-matrix", f"as:{name}", f"owner:{owner}"],
                )
                repo.upsert(f)
                counts["findings"] += 1
    return counts

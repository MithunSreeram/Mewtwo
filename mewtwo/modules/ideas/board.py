"""Ideas board (v0.6): hypotheses per endpoint, from you or suggested by the AI analyst.

The AI analyst reads only what is already stored (app model, JS routes, latest recon diff, authz matrix, existing
ideas). It never sends traffic, so it can't break scope or rate limits. You decide what to test.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

STATUSES = ["idea", "testing", "dead_end", "finding"]
PRIORITIES = ["high", "medium", "low"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def add(db, target_id: str, hypothesis: str, endpoint: str = "", rationale: str = "", priority: str = "medium",
        source: str = "me") -> str:
    iid = str(uuid.uuid4())
    db["ideas"].insert({
        "id": iid, "target_id": target_id, "endpoint": endpoint, "hypothesis": hypothesis.strip(),
        "rationale": rationale, "priority": priority if priority in PRIORITIES else "medium", "status": "idea",
        "notes": "", "source": source, "created_at": _now(), "updated_at": _now(),
    }, pk="id")
    return iid


def find(db, target_id: str, prefix: str) -> dict:
    rows = [dict(r) for r in db["ideas"].rows_where("target_id = ? AND id LIKE ?", [target_id, prefix + "%"])]
    if len(rows) != 1:
        raise LookupError(f"{len(rows)} ideas match {prefix!r}")
    return rows[0]


def update(db, target_id: str, prefix: str, status: str | None = None, note: str | None = None) -> dict:
    row = find(db, target_id, prefix)
    changes = {"updated_at": _now()}
    if status:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        changes["status"] = status
    if note:
        stamp = _now()[:16].replace("T", " ")
        changes["notes"] = (row["notes"] + "\n" if row["notes"] else "") + f"[{stamp}] {note}"
    db["ideas"].update(row["id"], changes)
    return {**row, **changes}


def listing(db, target_id: str, status: str | None = None) -> list[dict]:
    where, args = "target_id = ?", [target_id]
    if status:
        where += " AND status = ?"
        args.append(status)
    rows = [dict(r) for r in db["ideas"].rows_where(where, args)]
    order = {p: i for i, p in enumerate(PRIORITIES)}
    return sorted(rows, key=lambda r: (STATUSES.index(r["status"]) if r["status"] in STATUSES else 9,
                                       order.get(r["priority"], 9), r["created_at"]))


def analyst_context(db, target_id: str, max_endpoints: int = 120) -> dict:
    """Everything the AI analyst may see. Built from the local DB only; secrets are never included."""
    from ..app.model import endpoints
    from ..recon.snapshots import diff, history

    eps = endpoints(db, target_id)[:max_endpoints]
    ctx: dict = {
        "endpoints": [
            {"method": e["method"], "host": e["host"], "template": e["template"], "params": e["params"],
             "id_params": e["id_params"], "seen_as": e["sessions"], "statuses": e["statuses"],
             "visited": e["visited"]}
            for e in eps if e["in_scope"]
        ],
    }
    snaps = history(db, target_id)
    if len(snaps) >= 2:
        ctx["new_since_last_snapshot"] = diff(json.loads(snaps[-2]["data_json"]), json.loads(snaps[-1]["data_json"]))
    if "authz_results" in db.table_names():
        ctx["authz_verdicts"] = sorted({
            f"{r['method']} {r['template']} as {r['session']}: {r['verdict']}"
            for r in db["authz_results"].rows_where("target_id = ?", [target_id])
        })[:200]
    if "technologies" in db.table_names():
        ctx["technologies"] = sorted({f"{r['host']}: {r['name']} {r['version'] or ''}".strip()
                                      for r in db["technologies"].rows_where("target_id = ?", [target_id])})[:80]
    if "program" in db.table_names():
        prog = list(db["program"].rows_where("target_id = ?", [target_id]))
        if prog:
            ctx["program_ineligible_vulns"] = json.loads(prog[0].get("excluded_vulns") or "[]")
            ctx["program_notes"] = prog[0].get("notes") or ""
    try:
        from ..graph.build import build, chains

        ctx["attack_chains"] = [{"title": c["title"], "path": c["path"], "why": c["why"]}
                                for c in chains(build(db, target_id))[:15]]
    except Exception:  # the graph is a bonus for the analyst, never a blocker
        pass
    ctx["existing_ideas"] = [f"{r['endpoint']}: {r['hypothesis']} [{r['status']}]" for r in listing(db, target_id)]
    return ctx


def suggest(db, target_id: str, ai, max_ideas: int = 10) -> list[str]:
    """Ask the AI analyst for ranked hypotheses; store them as source=ai. Returns new idea IDs."""
    result = ai.suggest_ideas(analyst_context(db, target_id), max_ideas=max_ideas)
    ids = []
    existing = {(r["endpoint"], r["hypothesis"].lower()) for r in listing(db, target_id)}
    for it in (result or {}).get("ideas", [])[:max_ideas]:
        hyp = (it.get("hypothesis") or "").strip()
        ep = (it.get("endpoint") or "").strip()
        if not hyp or (ep, hyp.lower()) in existing:
            continue
        ids.append(add(db, target_id, hyp, ep, it.get("rationale", ""), it.get("priority", "medium"), source="ai"))
    return ids

"""Recon snapshots and diffs (v0.6): what changed since the last run?

New attack surface is where duplicates are rarest. Every recon run, crawl and traffic import stores a snapshot of what
is known; `mewtwo recon diff` compares two snapshots kind by kind. Secrets found in JS are stored only as a hash.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

KINDS = ["subdomains", "ports", "technologies", "endpoints", "parameters", "js_findings"]


def _rows(db, table: str, target_id: str) -> list[dict]:
    if table not in db.table_names():
        return []
    return [dict(r) for r in db[table].rows_where("target_id = ?", [target_id])]


def collect(db, target_id: str) -> dict[str, list[str]]:
    from ..app.model import template_path

    data: dict[str, set[str]] = {k: set() for k in KINDS}
    for r in _rows(db, "subdomains", target_id):
        data["subdomains"].add(r["hostname"])
    for r in _rows(db, "ports", target_id):
        data["ports"].add(f"{r['host']}:{r['port']}/{r.get('service') or '?'}")
    for r in _rows(db, "technologies", target_id):
        data["technologies"].add(f"{r['host']}: {r['name']} {r.get('version') or ''}".strip())
    for r in _rows(db, "urls", target_id):
        u = urlparse(r["url"])
        tpl = f"{r.get('method') or 'GET'} {u.hostname}{template_path(u.path)}"
        data["endpoints"].add(tpl)
        for p in parse_qs(u.query, keep_blank_values=True):
            data["parameters"].add(f"{tpl} ?{p}")
    for r in _rows(db, "traffic", target_id):
        if r.get("source") == "authz-replay":
            continue
        tpl = f"{r['method']} {r['host']}{r['template']}"
        data["endpoints"].add(tpl)
        for p in json.loads(r.get("params_json") or "{}"):
            data["parameters"].add(f"{tpl} ?{p}")
    for r in _rows(db, "js_secrets", target_id):
        if r["secret_type"] == "endpoint":
            data["endpoints"].add(f"? {urlparse(r['source_url']).hostname}{template_path(r['value'].split('?')[0])} (from JS)")
        else:
            digest = hashlib.sha256(r["value"].encode()).hexdigest()[:12]
            data["js_findings"].add(f"{r['secret_type']} in {r['source_url']} [sha256:{digest}]")
    return {k: sorted(v) for k, v in data.items()}


def take(db, target_id: str, label: str) -> str:
    sid = str(uuid.uuid4())
    db["snapshots"].insert({
        "id": sid, "target_id": target_id, "label": label,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data_json": json.dumps(collect(db, target_id)),
    }, pk="id")
    return sid


def history(db, target_id: str) -> list[dict]:
    return [dict(r) for r in db["snapshots"].rows_where("target_id = ?", [target_id], order_by="created_at, rowid")]


def diff(old: dict[str, list[str]], new: dict[str, list[str]]) -> dict[str, dict[str, list[str]]]:
    out = {}
    for k in KINDS:
        a, b = set(old.get(k, [])), set(new.get(k, []))
        if a != b:
            out[k] = {"added": sorted(b - a), "removed": sorted(a - b)}
    return out

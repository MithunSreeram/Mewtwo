"""App model from real traffic (v0.5).

Import what the hunter already captured while browsing (HAR from the browser dev tools, Burp "Save items" XML) and
turn it into a map of endpoints: method + path template (`/api/orders/{id}`), parameters, object-ID parameters and
which identity saw what. JS-discovered routes that never showed up in traffic are listed as *unvisited*.
Import never sends a request; it only reads files.
"""

from __future__ import annotations

import base64
import json
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from ... import guard

MAX_BODY = 64 * 1024
AUTH_HEADERS = {"cookie", "authorization", "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token"}

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUM = re.compile(r"^\d+$")
_ID_PARAM = re.compile(r"(?:^|_|-)(?:id|uid|uuid|guid|key|number|no)$|^(?:id|uid|uuid)", re.I)


def template_path(path: str) -> str:
    """`/api/orders/123/items/9f86...` -> `/api/orders/{id}/items/{hash}`."""
    out = []
    for seg in (path or "/").split("/"):
        if _NUM.match(seg):
            out.append("{id}")
        elif _UUID.match(seg):
            out.append("{uuid}")
        elif _HEX.match(seg):
            out.append("{hash}")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def id_params(params: dict[str, str]) -> list[str]:
    """Parameters that look like object references (by name, or by a numeric/UUID value)."""
    out = []
    for k, v in params.items():
        if _ID_PARAM.search(k) or _NUM.match(v or "") or _UUID.match(v or ""):
            out.append(k)
    return out


def _entry(method, url, req_headers, req_body, status, resp_type, resp_body, source, session):
    u = urlparse(url)
    params = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    return {
        "id": str(uuid.uuid4()),
        "source": source,
        "session": session or "",
        "method": method.upper(),
        "url": url,
        "host": (u.hostname or "").lower(),
        "path": u.path or "/",
        "template": template_path(u.path),
        "params_json": json.dumps(params),
        "req_headers_json": json.dumps(req_headers),
        "req_body": (req_body or "")[:MAX_BODY],
        "status": int(status or 0),
        "resp_type": resp_type or "",
        "resp_len": len(resp_body or ""),
        "resp_body": (resp_body or "")[:MAX_BODY],
        "imported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def parse_har(text: str, source: str = "har", session: str = "") -> list[dict]:
    data = json.loads(text)
    out = []
    for e in data.get("log", {}).get("entries", []):
        req, resp = e.get("request", {}), e.get("response", {})
        headers = {h["name"]: h["value"] for h in req.get("headers", []) if not h["name"].startswith(":")}
        content = resp.get("content", {}) or {}
        body = content.get("text", "") or ""
        if content.get("encoding") == "base64":
            try:
                body = base64.b64decode(body).decode("utf-8", "replace")
            except Exception:
                body = ""
        out.append(_entry(
            req.get("method", "GET"), req.get("url", ""), headers, (req.get("postData") or {}).get("text", ""),
            resp.get("status", 0), content.get("mimeType", ""), body, source, session,
        ))
    return out


def _split_http(raw: str) -> tuple[str, dict, str]:
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return lines[0] if lines else "", headers, body


def parse_burp(text: str, session: str = "") -> list[dict]:
    root = ET.fromstring(text)
    out = []
    for item in root.iter("item"):
        def val(tag):
            el = item.find(tag)
            if el is None or el.text is None:
                return ""
            return base64.b64decode(el.text).decode("utf-8", "replace") if el.get("base64") == "true" else el.text

        _, req_headers, req_body = _split_http(val("request"))
        _, resp_headers, resp_body = _split_http(val("response"))
        out.append(_entry(
            val("method") or "GET", val("url"), req_headers, req_body, val("status") or 0,
            resp_headers.get("Content-Type", val("mimetype")), resp_body, "burp", session,
        ))
    return out


def import_file(db, target_id: str, path, session: str = "") -> tuple[int, int]:
    """Parse a HAR or Burp XML file into the traffic table. Returns (stored, out_of_scope)."""
    text = open(path, encoding="utf-8", errors="replace").read()
    entries = parse_burp(text, session) if text.lstrip().startswith("<") else parse_har(text, session=session)
    scope = guard.policy().scope
    stored = oos = 0
    for e in entries:
        if not e["url"].startswith(("http://", "https://")):
            continue
        e["target_id"] = target_id
        e["in_scope"] = int(scope.allows(e["url"]))
        oos += 0 if e["in_scope"] else 1
        db["traffic"].insert(e, pk="id")
        stored += 1
    return stored, oos


def endpoints(db, target_id: str) -> list[dict]:
    """Endpoints grouped by (method, host, template), merged with JS-discovered routes."""
    groups: dict[tuple, dict] = {}
    for r in db["traffic"].rows_where("target_id = ? AND source != 'authz-replay'", [target_id]):
        key = (r["method"], r["host"], r["template"])
        g = groups.setdefault(key, {
            "method": r["method"], "host": r["host"], "template": r["template"], "hits": 0,
            "params": set(), "id_params": set(), "sessions": set(), "statuses": set(),
            "in_scope": bool(r["in_scope"]), "visited": True,
        })
        params = json.loads(r["params_json"] or "{}")
        g["hits"] += 1
        g["params"] |= set(params)
        g["id_params"] |= set(id_params(params))
        if "{" in r["template"]:
            g["id_params"].add("(path)")
        if r["session"]:
            g["sessions"].add(r["session"])
        g["statuses"].add(r["status"])

    seen_templates = {t for (_, _, t) in groups}
    if "js_secrets" in db.table_names():
        for r in db["js_secrets"].rows_where("target_id = ? AND secret_type = 'endpoint'", [target_id]):
            route = r["value"].split("?")[0]
            if not route.startswith("/"):
                continue
            tpl = template_path(route)
            if tpl in seen_templates:
                continue
            seen_templates.add(tpl)
            host = (urlparse(r["source_url"]).hostname or "").lower()
            groups[("?", host, tpl)] = {
                "method": "?", "host": host, "template": tpl, "hits": 0, "params": set(), "id_params": set(),
                "sessions": set(), "statuses": set(), "in_scope": True, "visited": False,
            }
    rows = []
    for g in groups.values():
        rows.append({**g, "params": sorted(g["params"]), "id_params": sorted(g["id_params"]),
                     "sessions": sorted(g["sessions"]), "statuses": sorted(g["statuses"])})
    return sorted(rows, key=lambda g: (g["visited"], g["host"], g["template"], g["method"]))

"""FastAPI app for the Mewtwo local dashboard (v1).

Localhost-only by design. Read endpoints expose workspace data; action endpoints start
recon / surface / hunt as background jobs whose progress streams over a WebSocket.

The dashboard never talks to a target itself. Jobs call the same runners as the CLI, and those
send every request through ``mewtwo.guard``. Before each job the dashboard pins the guard's policy
to the active workspace (its scope, program rate limit and required headers, plus ``--dry-run``),
and it refuses to switch workspaces while a job runs, so a job can never be checked against the
wrong workspace's scope.

Secrets (ANTHROPIC_API_KEY, authz session headers) are never serialised to the browser: the UI
only learns whether AI is configured, as a boolean.
"""

from __future__ import annotations

import hmac

import json
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import config, guard
from ..db import get_db
from .jobs import JobHub

# Host header values accepted by default. The browser cannot forge the Host header, so an
# allowlist here defeats DNS-rebinding: a malicious page that re-points its domain to
# 127.0.0.1 still sends `Host: evil.com`, which is rejected. "testserver" is Starlette's
# TestClient host (harmless: no real browser sends it). Ports are ignored in matching.
_DEFAULT_ALLOWED_HOSTS = ["localhost", "127.0.0.1", "::1", "[::1]", "testserver"]
_LOOPBACK_CLIENTS = {"127.0.0.1", "::1"}
_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Header the frontend sends on every state-changing request. A cross-site page cannot add a
# custom header without a CORS preflight, which this app never answers, so a form POST from
# another site (CSRF) is rejected even though its Host header is a loopback name.
CSRF_HEADER = "x-mewtwo"
# Per-launch access token. `mewtwo serve` makes a random one each run and opens the dashboard with it in the
# URL fragment (never sent to the server or written to logs); the page keeps it in sessionStorage and sends it
# on every API call and on the live-log WebSocket. Other programs and users on the machine don't have it.
TOKEN_HEADER = "x-mewtwo-token"

_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
        "connect-src 'self' {ws}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

_STATIC = Path(__file__).parent / "static"
RECON_STEPS = {"subdomains", "ports", "tech", "urls", "js", "wayback"}
_LOG_FIELDS = ("ts", "action", "method", "url", "status", "reason", "passive")


# Request bodies must be module-level: with `from __future__ import annotations`, route
# annotations are strings that FastAPI resolves against this module's globals, so a model
# defined inside create_app() would not resolve (and silently fall back to query params).
class ReconReq(BaseModel):
    passive_only: bool = False
    steps: list[str] | None = None


class HuntReq(BaseModel):
    category: str | None = None
    checks: list[str] | None = None


class WorkspaceReq(BaseModel):
    name: str
    domain: str = ""
    platform: str = ""
    program_url: str = ""


class ScopeReq(BaseModel):
    pattern: str
    scope_type: str = "in"   # in | out | info
    notes: str = ""


class ScopeBulkReq(BaseModel):
    text: str
    scope_type: str = "in"
    notes: str = ""


class ScopeEditReq(BaseModel):
    pattern: str | None = None
    scope_type: str | None = None
    notes: str | None = None


class HeaderItem(BaseModel):
    name: str
    value: str = ""
    keep: bool = False      # keep the stored value (the UI never receives masked values)


class ProgramReq(BaseModel):
    rate: float | None = None           # None = default rate
    headers: list[HeaderItem] = []
    excluded_vulns: list[str] = []
    notes: str = ""


class ImportPreviewReq(BaseModel):
    platform: str                   # hackerone | bugcrowd
    mode: str = "paste"             # api | paste
    handle: str = ""                # HackerOne handle, or Bugcrowd engagement id/code
    username: str = ""              # HackerOne API username
    token: str = ""                 # used for this one request, never stored or logged
    region: str = "us"              # Bugcrowd: us | eu
    text: str = ""                  # pasted or uploaded export


class ImportApplyItem(BaseModel):
    pattern: str
    action: str                     # in | out
    note: str = ""


class ImportApplyReq(BaseModel):
    platform: str = ""
    program: str = ""
    items: list[ImportApplyItem]


class WorkspaceEditReq(BaseModel):
    name: str
    domain: str = ""
    platform: str = ""
    program_url: str = ""


# --------------------------------------------------------------------------- helpers

def _active_db():
    ws = config.active_workspace()
    if ws is None:
        raise HTTPException(404, "No active workspace. Run `mewtwo init <target>` first.")
    return ws, get_db(config.db_path(ws))


def _target(db):
    rows = list(db["targets"].rows)
    if not rows:
        raise HTTPException(404, "Workspace has no target.")
    return rows[0]


def _count(db, table: str, where: str = "", params=None) -> int:
    if table not in db.table_names():
        return 0
    if where:
        return db[table].count_where(where, params or [])
    return db[table].count


def _strip_json_keys(row: dict) -> dict:
    """Normalise *_json column names to plain keys for the frontend."""
    return {(k[:-5] if k.endswith("_json") else k): v for k, v in row.items()}


def _in_scope_patterns(db, target_id: str) -> list[str]:
    return [r["pattern"] for r in db["scope"].rows_where(
        "target_id = ? AND scope_type = 'in_scope'", [target_id])]


def pin_policy(db, target_id: str, ws: Path) -> guard.Policy:
    """Load the active workspace's scope + program rules into the guard for the next job.

    `guard.policy()` caches one policy per process, which suits a CLI run but not a long-lived
    server where scope is edited and workspaces are switched. Each job therefore starts from a
    freshly loaded policy. ``--dry-run`` (set on `mewtwo --dry-run serve`) is kept by load_policy.
    """
    pol = guard.load_policy(db, target_id, ws)
    guard.configure(policy=pol)
    return pol


_TYPE_MAP = {"in": "in_scope", "out": "out_of_scope", "info": "informational"}
_TYPE_SHORT = {v: k for k, v in _TYPE_MAP.items()}
_MAX_BULK = 500


def _scope_type(short: str) -> str:
    if short not in _TYPE_MAP:
        raise HTTPException(400, "scope_type must be in, out or info")
    return _TYPE_MAP[short]


def _valid_pattern(pattern: str, block: bool = False) -> dict:
    try:
        return guard.validate_pattern(pattern, block=block)
    except ValueError as e:
        raise HTTPException(400, str(e))


def _split_targets(text: str) -> list[str]:
    """A pasted list: one target per line, or separated by commas or spaces. '#' starts a
    comment."""
    items = []
    for line in text.splitlines():
        if not line.lstrip().startswith(("http://", "https://")):
            line = line.split("#", 1)[0]
        for part in line.replace(",", " ").split():
            part = part.strip().strip("\"'`<>")
            if part:
                items.append(part)
    return items


def _validate_program_url(url: str) -> str:
    url = (url or "").strip()
    if url and urlparse(url).scheme not in ("http", "https"):
        raise HTTPException(400, "The program URL must start with http:// or https://.")
    return url


def _safe_url(url: str | None) -> str:
    """Only hand http(s) links to the browser (a stored `javascript:` URL is not a link)."""
    if url and urlparse(url).scheme in ("http", "https"):
        return url
    return ""


# --------------------------------------------------------------------------- app

def create_app(allowed_hosts: list[str] | None = None, loopback_only: bool = False,
               token: str | None = None) -> FastAPI:
    """Build the app.

    allowed_hosts  Host header allowlist (anti DNS-rebinding). Defaults to loopback names.
    loopback_only  when True, reject any request whose peer IP is not loopback (defence in
                   depth; `mewtwo serve` enables it while bound to 127.0.0.1). An SSH tunnel
                   arrives as 127.0.0.1, so it passes; a direct hit on a bound LAN IP does not.
    token          when set, every /api/ request needs it in the X-Mewtwo-Token header and the /ws
                   connection needs it as ?token=. `mewtwo serve` always sets one.
    """
    app = FastAPI(title="Mewtwo", docs_url=None, redoc_url=None, openapi_url=None)
    hub = JobHub()
    app.state.hub = hub
    hosts = allowed_hosts or _DEFAULT_ALLOWED_HOSTS
    host_names = {h.lower().strip("[]") for h in hosts}

    def _token_ok(given: str | None) -> bool:
        if token is None:
            return True
        return bool(given) and hmac.compare_digest(given.encode(), token.encode())

    def _origin_ok(origin: str | None) -> bool:
        """An Origin header, when present, must name one of the allowed hosts."""
        if not origin:
            return True
        if origin == "null":
            return False
        return (urlparse(origin).hostname or "").lower() in host_names

    # 1. Host header allowlist: primary DNS-rebinding defence (covers HTTP and WebSocket).
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)

    # 2. CSRF guard + security headers on every HTTP response.
    @app.middleware("http")
    async def _csrf_and_headers(request: Request, call_next):
        if request.url.path.startswith("/api/") and not _token_ok(request.headers.get(TOKEN_HEADER)):
            return JSONResponse(
                {"detail": "forbidden: open the dashboard from the link `mewtwo serve` printed"},
                status_code=401,
            )
        if request.method in _UNSAFE_METHODS:
            # Browsers send Origin on every POST/PUT/PATCH/DELETE from a page, so a change that arrives
            # without one did not come from the dashboard tab: refuse it.
            origin = request.headers.get("origin")
            if request.headers.get(CSRF_HEADER) != "1" or not origin or not _origin_ok(origin):
                return JSONResponse({"detail": "forbidden: cross-site request"}, status_code=403)
        response = await call_next(request)
        # The Host header has already passed the allowlist, so it is safe to name in the CSP.
        host = request.headers.get("host", "")
        if (urlparse(f"//{host}").hostname or "").lower() not in host_names:
            host = ""
        for k, v in _SECURITY_HEADERS.items():
            if k == "Content-Security-Policy":
                v = v.format(ws=f"ws://{host} wss://{host}" if host else "")
            response.headers.setdefault(k, v)
        return response

    # 3. Loopback-only client guard: defence in depth for the default localhost bind.
    if loopback_only:
        @app.middleware("http")
        async def _loopback_guard(request: Request, call_next):
            client = request.client.host if request.client else ""
            if client not in _LOOPBACK_CLIENTS:
                return JSONResponse({"detail": "forbidden: non-loopback client"}, status_code=403)
            return await call_next(request)

    # NOTE: no CORSMiddleware is installed, by design. Without CORS headers the browser's
    # same-origin policy blocks any cross-origin site from reading these endpoints.

    def _no_job_running(action: str) -> None:
        if hub.running:
            raise HTTPException(409, f"Can't {action} while a {hub.state['job']} job is running.")

    # ---- static frontend ----
    @app.get("/")
    async def index():
        return FileResponse(_STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=_STATIC), name="static")

    # ---- read: meta ----
    @app.get("/api/health")
    async def health():
        ws = config.active_workspace()
        return {
            "status": "ok",
            "active_workspace": ws.name if ws else None,
            "ai_configured": bool(config.anthropic_api_key()),
            "dry_run": guard._dry_run_flag,
        }

    @app.get("/api/workspaces")
    async def workspaces():
        active = config.active_workspace()
        out = []
        for d in sorted(config.workspaces_dir().iterdir()):
            if not d.is_dir():
                continue
            findings = 0
            db_p = d / "mewtwo.db"
            if db_p.exists():
                try:
                    findings = _count(get_db(db_p), "findings")
                except Exception:
                    pass
            out.append({
                "slug": d.name,
                "active": bool(active and active.resolve() == d.resolve()),
                "findings": findings,
            })
        return out

    @app.post("/api/workspaces/{slug}/activate")
    async def activate(slug: str):
        _no_job_running("switch workspace")
        from ..utils.validators import slugify
        if slugify(slug) != slug:
            raise HTTPException(400, "Invalid workspace name.")
        try:
            config.set_active_workspace(slug)
        except FileNotFoundError:
            raise HTTPException(404, f"Workspace '{slug}' not found.")
        guard.configure(policy=None)
        return {"active": slug}

    @app.post("/api/workspaces")
    async def create_workspace(req: WorkspaceReq):
        """Create a workspace and set it active: the UI equivalent of `mewtwo init`."""
        _no_job_running("switch workspace")
        from ..models.target import Target
        from ..storage.targets import TargetRepository
        from ..utils.validators import slugify

        name = req.name.strip()
        slug = slugify(name) if name else ""
        if not slug:
            raise HTTPException(400, "Workspace name is required.")
        ws = config.workspace_path(slug)
        if ws.exists():
            config.set_active_workspace(slug)
            guard.configure(policy=None)
            return {"slug": slug, "created": False, "active": True}

        ws.mkdir(parents=True, exist_ok=True)
        (ws / "reports").mkdir(exist_ok=True)
        (ws / "evidence").mkdir(exist_ok=True)
        db = get_db(config.db_path(ws))
        target = Target(name=name, slug=slug, platform=req.platform, program_url=req.program_url)
        TargetRepository(db).upsert(target)
        db["targets"].update(target.id, {"root_domain": req.domain.strip()})
        config.set_active_workspace(slug)
        guard.configure(policy=None)
        return {"slug": slug, "created": True, "active": True}

    @app.get("/api/checks")
    async def checks():
        """Catalog of available hunt checks (for the UI to display/select)."""
        from ..modules.hunt.checks import ALL_CHECKS
        return [{
            "name": c.name, "vuln_class": c.vuln_class, "description": c.description,
            "categories": c.applicable_categories,
        } for c in ALL_CHECKS]

    @app.get("/api/status")
    async def status():
        ws, db = _active_db()
        t = _target(db)
        tid = t["id"]
        return {
            "workspace": ws.name,
            "target": {
                "name": t.get("name"),
                "platform": t.get("platform"),
                "program_url": _safe_url(t.get("program_url")),
                "root_domain": t.get("root_domain"),
            },
            "counts": {
                "subdomains": _count(db, "subdomains", "target_id = ?", [tid]),
                "alive": _count(db, "subdomains", "target_id = ? AND is_alive = 1", [tid]),
                "urls": _count(db, "urls", "target_id = ?", [tid]),
                "vectors": _count(db, "attack_vectors", "target_id = ?", [tid]),
                "vectors_checked": _count(
                    db, "attack_vectors", "target_id = ? AND checked = 1", [tid]),
                "findings": _count(db, "findings", "target_id = ?", [tid]),
                "js_secrets": _count(db, "js_secrets", "target_id = ?", [tid]),
            },
        }

    @app.get("/api/program")
    async def program():
        """What the scope guard will enforce for the next job, plus the editable program rules.

        Header values that look like credentials (Authorization, Cookie, *token*, ...) are never
        sent to the browser: the UI shows them masked and sends ``keep`` to leave them unchanged.
        """
        from ..program_rules import get_program, is_sensitive
        ws, db = _active_db()
        tid = _target(db)["id"]
        pol = guard.load_policy(db, tid, ws)
        prog = get_program(db, tid)
        return {
            "rate": pol.rate,
            "rate_limit": prog["rate_limit"],          # None = default
            "default_rate": guard.DEFAULT_RATE,
            "headers": sorted(pol.headers),            # header names only
            "header_items": [
                {"name": k, "value": "" if is_sensitive(k) else v, "masked": is_sensitive(k)}
                for k, v in prog["headers"].items()
            ],
            "excluded_vulns": prog["excluded_vulns"],
            "notes": prog["notes"],
            "dry_run": pol.dry_run,
            "in_scope": [r.raw for r in pol.scope.allow],
            "out_of_scope": [r.raw for r in pol.scope.deny],
        }

    @app.put("/api/program")
    async def program_save(req: ProgramReq):
        """Save program rules: the dashboard's version of `mewtwo program set`, same code path."""
        _no_job_running("change program rules")
        from ..program_rules import get_program, save_program
        ws, db = _active_db()
        tid = _target(db)["id"]
        stored = get_program(db, tid)["headers"]
        headers = {}
        for h in req.headers:
            name = h.name.strip()
            if h.keep:
                match = [k for k in stored if k.lower() == name.lower()]
                if not match:
                    raise HTTPException(400, f"No stored value for {name}; enter one.")
                headers[name] = stored[match[0]]
            else:
                headers[name] = h.value
        try:
            save_program(db, tid, rate=req.rate, headers=headers, replace_headers=True,
                         excluded=req.excluded_vulns, replace_excluded=True, notes=req.notes)
        except ValueError as e:
            raise HTTPException(400, str(e))
        pin_policy(db, tid, ws)
        return await program()

    @app.patch("/api/workspace")
    async def workspace_edit(req: WorkspaceEditReq):
        """Edit the active workspace's target details. The folder name (slug) stays the same."""
        _no_job_running("edit the workspace")
        ws, db = _active_db()
        t = _target(db)
        name = req.name.strip()
        if not name:
            raise HTTPException(400, "The workspace needs a name.")
        domain = req.domain.strip().lower()
        if domain:
            v = _valid_pattern(domain)
            if v["kind"] not in ("domain", "ip"):
                raise HTTPException(400, "The root domain must be a plain domain like example.com.")
            domain = v["pattern"]
        db["targets"].update(t["id"], {
            "name": name, "root_domain": domain, "platform": req.platform.strip(),
            "program_url": _validate_program_url(req.program_url),
        })
        return await status()

    @app.get("/api/requests")
    async def requests_log(last: int = 100):
        """Recent lines of the guard's request log (sent, blocked, dry-run)."""
        ws, _ = _active_db()
        log = ws / "requests.jsonl"
        if not log.exists():
            return []
        last = max(1, min(last, 1000))
        out = []
        for line in log.read_text(encoding="utf-8").splitlines()[-last:]:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            out.append({k: e.get(k) for k in _LOG_FIELDS})
        return list(reversed(out))

    @app.get("/api/scope")
    async def scope():
        ws, db = _active_db()
        tid = _target(db)["id"]
        return [dict(r) for r in db["scope"].rows_where("target_id = ?", [tid])]

    @app.get("/api/scope/validate")
    async def scope_validate(pattern: str = "", block: bool = False):
        """Live check for the add-rule form: is this a pattern the guard understands?
        ``block`` is set when the form is adding an out-of-scope rule, which may be broader."""
        try:
            v = guard.validate_pattern(pattern, block=block)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        ws = config.active_workspace()
        dup = None
        if ws is not None:
            db = get_db(config.db_path(ws))
            rows = list(db["targets"].rows)
            if rows:
                hit = list(db["scope"].rows_where(
                    "target_id = ? AND pattern = ?", [rows[0]["id"], v["pattern"]]))
                dup = _TYPE_SHORT.get(hit[0]["scope_type"]) if hit else None
        return {"ok": True, **v, "duplicate": dup}

    @app.get("/api/scope/check")
    async def scope_check(url: str):
        """Would the guard allow a request to this URL? Same answer as `mewtwo scope check`."""
        ws, db = _active_db()
        url = url.strip()
        if "://" not in url:
            url = "https://" + url
        if urlparse(url).scheme not in ("http", "https") or not urlparse(url).hostname:
            raise HTTPException(400, "Enter a URL like https://app.example.com/login.")
        pol = guard.load_policy(db, _target(db)["id"], ws)
        ok, reason = pol.scope.check(url)
        return {"url": url, "allowed": ok, "reason": reason}

    def _add_rule(db, tid: str, pattern: str, stype: str, notes: str) -> None:
        from ..models.target import ScopeEntry, ScopeType
        from ..storage.targets import ScopeRepository
        ScopeRepository(db).add(ScopeEntry(
            target_id=tid, pattern=pattern, scope_type=ScopeType(stype), notes=notes.strip()))

    def _no_widening(stype: str) -> None:
        # Tightening scope mid-job is allowed (a new out-of-scope rule takes effect on the next
        # request, which is how you stop a running job from touching a host). Widening is not.
        if hub.running and stype != "out_of_scope":
            job = hub.state["job"]
            raise HTTPException(409, f"Can't widen scope while a {job} job is running. "
                                     "You can still add out-of-scope rules.")

    @app.post("/api/scope")
    async def scope_add(req: ScopeReq):
        stype = _scope_type(req.scope_type)
        _no_widening(stype)
        ws, db = _active_db()
        tid = _target(db)["id"]
        v = _valid_pattern(req.pattern, block=stype == _TYPE_MAP["out"])
        if db["scope"].count_where("target_id = ? AND pattern = ?", [tid, v["pattern"]]):
            raise HTTPException(409, f"{v['pattern']} is already a rule. Edit it instead.")
        _add_rule(db, tid, v["pattern"], stype, req.notes)
        pin_policy(db, tid, ws)   # later requests in this workspace see the new rule
        return {"added": v["pattern"], "kind": v["kind"]}

    @app.post("/api/scope/bulk")
    async def scope_bulk(req: ScopeBulkReq):
        """Add many rules from a pasted list. Bad or duplicate lines are skipped with a reason."""
        stype = _scope_type(req.scope_type)
        _no_widening(stype)
        ws, db = _active_db()
        tid = _target(db)["id"]
        items = _split_targets(req.text)
        if not items:
            raise HTTPException(400, "Paste at least one domain, wildcard, IP, CIDR range or URL.")
        if len(items) > _MAX_BULK:
            raise HTTPException(
                400, f"That's {len(items)} entries; add at most {_MAX_BULK} at a time.")
        existing = {r["pattern"] for r in db["scope"].rows_where("target_id = ?", [tid])}
        added, skipped = [], []
        for item in items:
            try:
                v = guard.validate_pattern(item, block=stype == _TYPE_MAP["out"])
            except ValueError as e:
                skipped.append({"pattern": item, "reason": str(e)})
                continue
            if v["pattern"] in existing:
                skipped.append({"pattern": item, "reason": "already a rule"})
                continue
            _add_rule(db, tid, v["pattern"], stype, req.notes)
            existing.add(v["pattern"])
            added.append(v["pattern"])
        if added:
            pin_policy(db, tid, ws)
        return {"added": added, "skipped": skipped}

    @app.patch("/api/scope/{rule_id}")
    async def scope_edit(rule_id: str, req: ScopeEditReq):
        _no_job_running("edit scope rules")
        ws, db = _active_db()
        tid = _target(db)["id"]
        rows = list(db["scope"].rows_where("id = ? AND target_id = ?", [rule_id, tid]))
        if not rows:
            raise HTTPException(404, "Rule not found.")
        changes = {}
        new_type = _scope_type(req.scope_type) if req.scope_type is not None \
            else rows[0]["scope_type"]
        if req.pattern is None and req.scope_type is not None:
            # a block may be broader than an allow rule (*/xmlrpc.php), so check it again as one
            _valid_pattern(rows[0]["pattern"], block=new_type == _TYPE_MAP["out"])
        if req.pattern is not None:
            v = _valid_pattern(req.pattern, block=new_type == _TYPE_MAP["out"])
            if v["pattern"] != rows[0]["pattern"] and db["scope"].count_where(
                    "target_id = ? AND pattern = ?", [tid, v["pattern"]]):
                raise HTTPException(409, f"{v['pattern']} is already a rule.")
            changes["pattern"] = v["pattern"]
        if req.scope_type is not None:
            changes["scope_type"] = _scope_type(req.scope_type)
        if req.notes is not None:
            changes["notes"] = req.notes.strip()
        if changes:
            db["scope"].update(rule_id, changes)
            pin_policy(db, tid, ws)
        return dict(db["scope"].get(rule_id))

    @app.delete("/api/scope")
    async def scope_remove(pattern: str):
        ws, db = _active_db()
        tid = _target(db)["id"]
        rows = list(db["scope"].rows_where("target_id = ? AND pattern = ?", [tid, pattern]))
        if hub.running and any(r["scope_type"] == "out_of_scope" for r in rows):
            job = hub.state["job"]
            raise HTTPException(409, f"Can't remove an out-of-scope rule while a {job} "
                                     "job is running.")
        from ..storage.targets import ScopeRepository
        ScopeRepository(db).remove(tid, pattern)
        pin_policy(db, tid, ws)
        return {"removed": pattern}

    # ---- scope import (HackerOne / Bugcrowd) ----
    @app.post("/api/import/preview")
    async def import_preview(req: ImportPreviewReq):
        """Parse a program's scope into a review list. Saves nothing.

        API credentials come in this request body only: they go to the platform's API host through
        guard.platform_client() and are never stored, logged or echoed back.
        """
        import os

        from .. import scope_import as si
        if req.platform not in ("hackerone", "bugcrowd"):
            raise HTTPException(400, "platform must be hackerone or bugcrowd")
        ws, db = _active_db()
        tid = _target(db)["id"]
        try:
            if req.mode == "api":
                if req.platform == "hackerone":
                    user = req.username or os.environ.get("HACKERONE_API_USERNAME", "")
                    tok = req.token or os.environ.get("HACKERONE_API_TOKEN", "")
                    if not (req.handle and user and tok):
                        raise HTTPException(400, "Enter the program handle, your API username "
                                                 "and your API token.")
                    res = await si.fetch_hackerone(req.handle, user, tok)
                else:
                    tok = req.token or os.environ.get("BUGCROWD_API_TOKEN", "")
                    if not (req.handle and tok):
                        raise HTTPException(400, "Enter the engagement code and your API token.")
                    region = "eu" if req.region == "eu" else "us"
                    res = await si.fetch_bugcrowd(req.handle, tok, region)
            elif req.mode == "paste":
                if len(req.text) > 5_000_000:
                    raise HTTPException(400, "That export is over 5 MB.")
                res = si.parse_text(req.platform, req.text)
            else:
                raise HTTPException(400, "mode must be api or paste")
        except si.ScopeImportError as e:
            raise HTTPException(502, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        existing = {r["pattern"]: _TYPE_SHORT.get(r["scope_type"], "")
                    for r in db["scope"].rows_where("target_id = ?", [tid])}
        res.items = si.classify(res.items, req.platform, existing)
        out = res.to_dict()
        out["program"]["policy"] = (out["program"].get("policy") or "")[:20000]
        return out

    @app.post("/api/import/apply")
    async def import_apply(req: ImportApplyReq):
        """Save the rules the user ticked on the review screen. Same validation as any rule."""
        if any(i.action == "in" for i in req.items):
            _no_widening("in_scope")
        ws, db = _active_db()
        tid = _target(db)["id"]
        if len(req.items) > 2000:
            raise HTTPException(400, "Import at most 2000 rules at a time.")
        existing = {r["pattern"] for r in db["scope"].rows_where("target_id = ?", [tid])}
        src = {"hackerone": "HackerOne", "bugcrowd": "Bugcrowd"}.get(req.platform, "import")
        tag = f"{src} {req.program}".strip()[:80]
        added, skipped = [], []
        # out-of-scope first, so a block is in place before the matching allow rules
        for it in sorted(req.items, key=lambda i: i.action != "out"):
            if it.action not in ("in", "out"):
                skipped.append({"pattern": it.pattern, "reason": "not a rule"})
                continue
            try:
                v = guard.validate_pattern(it.pattern, block=it.action == "out")
            except ValueError as e:
                skipped.append({"pattern": it.pattern, "reason": str(e)})
                continue
            if v["pattern"] in existing:
                skipped.append({"pattern": v["pattern"], "reason": "already a rule"})
                continue
            note = f"{tag} · {it.note}" if it.note else tag
            _add_rule(db, tid, v["pattern"], _TYPE_MAP[it.action], note[:200])
            existing.add(v["pattern"])
            added.append({"pattern": v["pattern"], "action": it.action})
        if added:
            pin_policy(db, tid, ws)
        return {"added": added, "skipped": skipped}

    # ---- read: data tables ----
    @app.get("/api/subdomains")
    async def subdomains():
        ws, db = _active_db()
        tid = _target(db)["id"]
        return [{
            "hostname": r["hostname"],
            "is_alive": bool(r.get("is_alive")),
            "status_code": r.get("status_code"),
        } for r in db["subdomains"].rows_where("target_id = ?", [tid])]

    @app.get("/api/urls")
    async def urls(limit: int = 500):
        ws, db = _active_db()
        tid = _target(db)["id"]
        out = []
        for r in db["urls"].rows_where("target_id = ?", [tid], limit=max(1, min(limit, 5000))):
            try:
                params = json.loads(r.get("parameters_json") or "[]")
            except json.JSONDecodeError:
                params = []
            out.append({"url": r["url"], "status_code": r.get("status_code"), "params": params})
        return out

    @app.get("/api/vectors")
    async def vectors():
        ws, db = _active_db()
        tid = _target(db)["id"]
        return [{
            "id": r["id"], "category": r["category"], "title": r["title"],
            "url": r["url"], "risk_rating": r.get("risk_rating"),
            "checked": bool(r.get("checked")),
        } for r in db["attack_vectors"].rows_where("target_id = ?", [tid])]

    @app.get("/api/js-secrets")
    async def js_secrets():
        ws, db = _active_db()
        tid = _target(db)["id"]
        return [{
            "secret_type": r.get("secret_type"), "value": r.get("value"),
            "confidence": r.get("confidence"), "source_url": r.get("source_url"),
        } for r in db["js_secrets"].rows_where("target_id = ?", [tid])]

    @app.get("/api/technologies")
    async def technologies():
        ws, db = _active_db()
        tid = _target(db)["id"]
        return [{
            "host": r.get("host"), "name": r.get("name"), "version": r.get("version"),
            "category": r.get("category"), "confidence": r.get("confidence"),
        } for r in db["technologies"].rows_where("target_id = ?", [tid])]

    @app.get("/api/findings")
    async def findings():
        ws, db = _active_db()
        tid = _target(db)["id"]
        return [{
            "id": r["id"], "title": r["title"], "vuln_class": r.get("vuln_class"),
            "severity": r.get("severity"), "status": r.get("status"), "url": r.get("url"),
            "parameter": r.get("parameter"),
        } for r in db["findings"].rows_where("target_id = ?", [tid])]

    @app.get("/api/findings/{finding_id}")
    async def finding_detail(finding_id: str):
        ws, db = _active_db()
        tid = _target(db)["id"]
        rows = list(db["findings"].rows_where(
            "id LIKE ? AND target_id = ?", [f"{finding_id}%", tid], limit=1))
        if not rows:
            raise HTTPException(404, "Finding not found.")
        r = dict(rows[0])
        for k in ("evidence_json", "reproduction_steps_json", "references_json",
                  "tags_json", "cvss_json"):
            if r.get(k):
                try:
                    r[k] = json.loads(r[k])
                except (json.JSONDecodeError, TypeError):
                    pass
        return _strip_json_keys(r)

    # ---- actions: jobs ----
    @app.get("/api/jobs")
    async def jobs_state():
        return hub.state

    def _start(name: str, factory) -> dict:
        try:
            hub.start(name, factory)
        except RuntimeError as e:
            raise HTTPException(409, str(e))
        return {"started": name}

    @app.post("/api/jobs/recon")
    async def start_recon(req: ReconReq):
        _no_job_running("start recon")
        ws, db = _active_db()
        t = _target(db)
        from ..models.target import Target
        from ..modules.recon.runner import run_full_recon
        from ..modules.recon.snapshots import take

        root = t.get("root_domain")
        if not root:
            raise HTTPException(400, "This workspace has no root domain. Create a workspace "
                                     "with a root domain (or `mewtwo init <name> -d example.com`).")
        patterns = _in_scope_patterns(db, t["id"])
        if not patterns:
            raise HTTPException(400, "No in-scope rules yet, so the scope guard would block "
                                     "everything. Add them in the Scope tab first "
                                     f"(e.g. {root} and *.{root}).")
        steps = set(req.steps) if req.steps else None
        if steps and not steps <= RECON_STEPS:
            bad = ", ".join(sorted(steps - RECON_STEPS))
            raise HTTPException(400, f"Unknown recon step(s): {bad}")
        target = Target(id=t["id"], name=t["name"], slug=t["slug"],
                        platform=t.get("platform") or "")
        pin_policy(db, t["id"], ws)

        def factory(progress):
            async def _run():
                progress({"phase": "recon", "detail": f"{root} ({len(patterns)} in-scope rule(s))"})
                summary = await run_full_recon(
                    target=target, db_path=config.db_path(ws), scope_patterns=patterns,
                    steps=steps, passive_only=req.passive_only, use_ai=False, domain=root,
                )
                take(get_db(config.db_path(ws)), t["id"], "recon run (dashboard)")
                return summary
            return _run()

        return _start("recon", factory)

    @app.post("/api/jobs/surface")
    async def start_surface():
        _no_job_running("start surface mapping")
        ws, db = _active_db()
        t = _target(db)
        from ..modules.surface.mapper import run_surface_map

        def factory(progress):
            async def _run():
                progress({"phase": "surface", "detail": "mapping heuristics"})
                vectors = await run_surface_map(t["id"], config.db_path(ws), use_ai=False)
                return {"vectors": len(vectors)}
            return _run()

        return _start("surface", factory)

    @app.post("/api/jobs/hunt")
    async def start_hunt(req: HuntReq):
        _no_job_running("start a hunt")
        ws, db = _active_db()
        t = _target(db)
        from ..modules.hunt.checks import ALL_CHECKS
        from ..modules.hunt.runner import run_hunt

        if not _in_scope_patterns(db, t["id"]):
            raise HTTPException(400, "No in-scope rules yet, so the scope guard would block every "
                                     "request. Add them in the Scope tab first.")
        known = {c.name for c in ALL_CHECKS}
        if req.checks and not set(req.checks) <= known:
            bad = ", ".join(sorted(set(req.checks) - known))
            raise HTTPException(400, f"Unknown check(s): {bad}")
        pin_policy(db, t["id"], ws)

        def factory(progress):
            async def _run():
                fs = await run_hunt(
                    target_id=t["id"], db_path=config.db_path(ws),
                    evidence_dir=config.evidence_dir(ws), category_filter=req.category,
                    check_names=req.checks or None, use_ai=False,
                )
                for f in fs:
                    sev = str(getattr(f.severity, "value", f.severity))
                    progress({"phase": "finding", "severity": sev, "title": f.title})
                return {"findings": len(fs)}
            return _run()

        return _start("hunt", factory)

    # ---- websocket: live job progress ----
    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket):
        # Browsers don't apply the same-origin policy to WebSockets, so check Origin here or any
        # site could open ws://127.0.0.1:8000/ws and read job output (cross-site WS hijacking).
        if not _origin_ok(ws.headers.get("origin")) or not _token_ok(ws.query_params.get("token")):
            await ws.close(code=1008)
            return
        if loopback_only and (ws.client.host if ws.client else "") not in _LOOPBACK_CLIENTS:
            await ws.close(code=1008)
            return
        await ws.accept()
        q = hub.subscribe()
        try:
            while True:
                event = await q.get()
                await ws.send_json(event)
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            hub.unsubscribe(q)

    return app

"""Scope guard — the one door every HTTP request in Mewtwo goes through.

Every request to a target passes `GuardTransport`, which:
  1. checks the URL against the workspace scope (out-of-scope rules always win; no in-scope rules = nothing allowed),
  2. waits for the program's rate limit,
  3. adds the program's required headers (e.g. ``X-Bug-Bounty: <handle>``),
  4. in ``--dry-run`` mode answers with a fake 599 response instead of sending anything,
  5. appends one line per request (sent, blocked or dry-run) to ``<workspace>/requests.jsonl``.

Passive OSINT sources (crt.sh, the Wayback Machine...) are not targets: they go through `passive_client()`, which only
allows a fixed list of hosts and is logged the same way.

Modules must never build their own ``httpx`` clients: use `client()` or `passive_client()`. A test enforces this.
"""

from __future__ import annotations

import fnmatch
import json
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx

PASSIVE_HOSTS = {
    "crt.sh",
    "api.hackertarget.com",
    "web.archive.org",
    "archive.org",
    "index.commoncrawl.org",
}

DEFAULT_RATE = 5.0  # requests per second when the program sets none
DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"


class OutOfScopeError(httpx.TransportError):
    """Raised instead of sending a request the scope does not allow."""


# ---------------------------------------------------------------------------
# Scope rules
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    """One scope pattern. Accepted forms:
    ``example.com``, ``*.example.com``, ``example.com:8443``, ``example.com/api/*``, ``https://example.com/admin*``.
    Without a port the rule matches any port; without a path it matches every path."""

    raw: str
    scheme: str | None
    host: str
    port: int | None
    path: str

    @classmethod
    def parse(cls, pattern: str) -> "Rule":
        raw = pattern.strip()
        text = raw
        scheme = None
        if "://" in text:
            scheme, text = text.split("://", 1)
            scheme = scheme.lower()
        hostport, _, path = text.partition("/")
        path = "/" + path if path else "*"
        host, port = hostport, None
        if hostport.count(":") == 1:
            host, p = hostport.split(":")
            port = int(p) if p.isdigit() else None
        return cls(raw, scheme, host.lower(), port, path)

    def matches(self, url: str) -> bool:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if not host or not fnmatch.fnmatchcase(host, self.host):
            return False
        if self.scheme and u.scheme != self.scheme:
            return False
        if self.port is not None:
            port = u.port or (443 if u.scheme == "https" else 80)
            if port != self.port:
                return False
        if self.path != "*":
            return fnmatch.fnmatchcase(u.path or "/", self.path)
        return True


@dataclass
class Scope:
    allow: list[Rule] = field(default_factory=list)
    deny: list[Rule] = field(default_factory=list)

    @classmethod
    def from_patterns(cls, in_scope: list[str], out_of_scope: list[str] = ()) -> "Scope":
        return cls([Rule.parse(p) for p in in_scope if p.strip()], [Rule.parse(p) for p in out_of_scope if p.strip()])

    def check(self, url: str) -> tuple[bool, str]:
        for r in self.deny:
            if r.matches(url):
                return False, f"out of scope (rule: {r.raw})"
        if not self.allow:
            return False, "no in-scope rules yet (add one: mewtwo scope add <pattern> --type in)"
        for r in self.allow:
            if r.matches(url):
                return True, f"in scope (rule: {r.raw})"
        return False, "not covered by any in-scope rule"

    def allows(self, url: str) -> bool:
        return self.check(url)[0]


# ---------------------------------------------------------------------------
# Policy = scope + program rules + run options
# ---------------------------------------------------------------------------

class RateLimiter:
    """Process-wide minimum spacing between requests (thread-safe, works across event loops)."""

    def __init__(self, rate: float):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()

    def reserve(self) -> float:
        """Reserve the next slot; return how long the caller must wait."""
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + self.interval
            return start - now


@dataclass
class Policy:
    scope: Scope
    rate: float = DEFAULT_RATE
    headers: dict[str, str] = field(default_factory=dict)
    dry_run: bool = False
    log_path: Path | None = None
    limiter: RateLimiter = field(init=False)

    def __post_init__(self):
        self.limiter = RateLimiter(self.rate)

    def log(self, **entry) -> None:
        if not self.log_path:
            return
        entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), **entry}
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


_policy: Policy | None = None
_dry_run_flag = False


def configure(*, dry_run: bool | None = None, policy: Policy | None = None) -> None:
    """Called by the CLI (``--dry-run``) and by tests. Resets the cached policy so it is reloaded."""
    global _policy, _dry_run_flag
    if dry_run is not None:
        _dry_run_flag = dry_run
    _policy = policy
    if _policy is not None and dry_run is not None:
        _policy.dry_run = dry_run


def load_policy(db, target_id: str, workspace: Path | None) -> Policy:
    rows = list(db["scope"].rows_where("target_id = ?", [target_id])) if "scope" in db.table_names() else []
    allow = [r["pattern"] for r in rows if r["scope_type"] == "in_scope"]
    deny = [r["pattern"] for r in rows if r["scope_type"] == "out_of_scope"]
    rate, headers = DEFAULT_RATE, {}
    if "program" in db.table_names():
        prog = list(db["program"].rows_where("target_id = ?", [target_id]))
        if prog:
            rate = prog[0].get("rate_limit") or DEFAULT_RATE
            headers = json.loads(prog[0].get("headers") or "{}")
    return Policy(
        scope=Scope.from_patterns(allow, deny),
        rate=float(rate),
        headers=headers,
        dry_run=_dry_run_flag,
        log_path=(workspace / "requests.jsonl") if workspace else None,
    )


def policy() -> Policy:
    """The policy for the active workspace (loaded once per process)."""
    global _policy
    if _policy is None:
        from . import config
        from .db import get_db

        ws = config.require_active_workspace()
        db = get_db(config.db_path(ws))
        targets = list(db["targets"].rows)
        if not targets:
            raise RuntimeError("Active workspace has no target.")
        _policy = load_policy(db, targets[0]["id"], ws)
    return _policy


# ---------------------------------------------------------------------------
# Transport + client factories
# ---------------------------------------------------------------------------

def _proxy_for(url: httpx.URL) -> str | None:
    from . import config

    if config.proxy():
        return config.proxy()
    host = url.host or ""
    if urllib.request.proxy_bypass(host):
        return None
    return urllib.request.getproxies().get(url.scheme)


class GuardTransport(httpx.AsyncBaseTransport):
    def __init__(self, pol: Policy, passive: bool = False, verify: bool = False):
        self.pol = pol
        self.passive = passive
        self.verify = verify
        self._inner: dict[str | None, httpx.AsyncHTTPTransport] = {}

    def _transport(self, url: httpx.URL) -> httpx.AsyncHTTPTransport:
        proxy = _proxy_for(url)
        if proxy not in self._inner:
            self._inner[proxy] = httpx.AsyncHTTPTransport(verify=self.verify, proxy=proxy)
        return self._inner[proxy]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        import asyncio

        url = str(request.url)
        if self.passive:
            ok = (request.url.host or "").lower() in PASSIVE_HOSTS
            reason = "passive source" if ok else "not an allowed passive source"
        else:
            ok, reason = self.pol.scope.check(url)
        if not ok:
            self.pol.log(action="blocked", method=request.method, url=url, reason=reason)
            raise OutOfScopeError(f"Blocked {url}: {reason}", request=request)

        if not self.passive:
            for k, v in self.pol.headers.items():
                request.headers.setdefault(k, v)

        if self.pol.dry_run:
            self.pol.log(action="dry-run", method=request.method, url=url, passive=self.passive)
            return httpx.Response(599, request=request, text="", headers={"x-mewtwo-dry-run": "1"})

        wait = self.pol.limiter.reserve()
        if wait > 0:
            await asyncio.sleep(wait)
        resp = await self._transport(request.url).handle_async_request(request)
        self.pol.log(action="sent", method=request.method, url=url, status=resp.status_code, passive=self.passive)
        return resp

    async def aclose(self) -> None:
        for t in self._inner.values():
            await t.aclose()


def client(
    *,
    timeout: float = 15.0,
    follow_redirects: bool = True,
    headers: dict | None = None,
    pol: Policy | None = None,
) -> httpx.AsyncClient:
    """HTTP client for target traffic. Every request is scope-checked, rate-limited, logged."""
    p = pol or policy()
    return httpx.AsyncClient(
        transport=GuardTransport(p),
        timeout=httpx.Timeout(timeout),
        follow_redirects=follow_redirects,
        headers={"User-Agent": DEFAULT_UA, **(headers or {})},
    )


def passive_client(*, timeout: float = 30.0, pol: Policy | None = None) -> httpx.AsyncClient:
    """HTTP client for passive OSINT sources only (see PASSIVE_HOSTS). Never reaches the target."""
    p = pol or policy()
    return httpx.AsyncClient(
        transport=GuardTransport(p, passive=True, verify=True),
        timeout=httpx.Timeout(timeout),
        follow_redirects=True,
        headers={"User-Agent": "mewtwo-recon"},
    )

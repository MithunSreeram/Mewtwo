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

import contextlib
import fnmatch
import ipaddress
import json
import re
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

# Bug bounty platforms' own APIs, used only to import a program's published scope. Never targets.
PLATFORM_HOSTS = {
    "api.hackerone.com",
    "hacker-api.bugcrowd.com",
    "hacker-api.eu.bugcrowd.net",
}
DEFAULT_RATE = 5.0  # requests per second when the program sets none
DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"


class OutOfScopeError(httpx.TransportError):
    """Raised instead of sending a request the scope does not allow."""


# ---------------------------------------------------------------------------
# Scope rules
# ---------------------------------------------------------------------------

def _as_network(text: str):
    """``10.0.0.0/24`` or ``2001:db8::/32`` as a network, else None (``1.2.3.4/api`` is a path)."""
    if "/" not in text:
        return None
    addr, _, prefix = text.partition("/")
    if not prefix.isdigit():
        return None
    try:
        ipaddress.ip_address(addr)
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


@dataclass(frozen=True)
class Rule:
    """One scope pattern. Accepted forms:

    ``example.com``, ``*.example.com``, ``example.com:8443``, ``example.com/api/*``,
    ``https://example.com/admin*``,
    an IP (``203.0.113.7``) or a CIDR range (``203.0.113.0/24``, ``2001:db8::/32``).
    Without a port the rule matches any port; without a path it matches every path."""

    raw: str
    scheme: str | None
    host: str
    port: int | None
    path: str
    net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    @classmethod
    def parse(cls, pattern: str) -> "Rule":
        raw = pattern.strip()
        text = raw
        scheme = None
        if "://" in text:
            scheme, text = text.split("://", 1)
            scheme = scheme.lower()
        net = _as_network(text)
        if net is not None:
            return cls(raw, scheme, str(net), None, "*", net)
        hostport, _, path = text.partition("/")
        path = "/" + path if path else "*"
        host, port = hostport, None
        if hostport.startswith("[") and "]" in hostport:          # [2001:db8::1]:8443
            host, _, rest = hostport[1:].partition("]")
            p = rest.lstrip(":")
            port = int(p) if p.isdigit() else None
        elif hostport.count(":") == 1:
            host, p = hostport.split(":")
            port = int(p) if p.isdigit() else None
        return cls(raw, scheme, host.lower(), port, path)

    def matches(self, url: str) -> bool:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if not host:
            return False
        if self.scheme and u.scheme != self.scheme:
            return False
        if self.net is not None:
            try:
                return ipaddress.ip_address(host) in self.net
            except ValueError:
                return False   # a hostname never matches an IP range (no DNS lookups here)
        if not fnmatch.fnmatchcase(host, self.host):
            return False
        if self.port is not None:
            port = u.port or (443 if u.scheme == "https" else 80)
            if port != self.port:
                return False
        if self.path != "*":
            return fnmatch.fnmatchcase(u.path or "/", self.path)
        return True


_HOST_CHARS = re.compile(r"^[a-z0-9*.-]+$")
# Two-label public suffixes: "*.co.uk" is as broad as "*.com".
_SHARED_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp", "co.in",
                    "co.nz", "co.za", "co.kr", "com.br", "com.cn", "com.mx", "com.sg", "com.tr",
                    "com.hk", "com.tw"}


def _idna(host: str) -> str:
    """``münchen.example`` as ``xn--mnchen-3ya.example``: the form a URL's host arrives in."""
    if host.isascii():
        return host
    try:
        return ".".join(lbl if lbl.isascii() else lbl.encode("idna").decode("ascii")
                        for lbl in host.split("."))
    except UnicodeError:
        raise ValueError("That host has characters that can't be written as a domain name.")


def validate_pattern(pattern: str, block: bool = False) -> dict:
    """Check a scope pattern before it is saved. Returns ``{"pattern", "kind"}`` with the pattern
    normalised (lower-case scheme and host, unicode hosts in punycode, a trailing dot on the host,
    a ``?query`` or ``#fragment`` and a lone trailing ``/`` dropped), or raises ValueError with a
    reason a person can act on. Used by the CLI and the dashboard alike.

    ``block=True`` is for out-of-scope rules. A block only ever narrows what the guard sends, so it
    may be broader than an allow rule: ``*ubereats.com``, ``example.*``, or ``*/xmlrpc.php``
    (that path on every host)."""
    raw = (pattern or "").strip()
    if not raw:
        raise ValueError("Enter a domain, wildcard, IP, CIDR range or URL.")
    if any(c.isspace() for c in raw):
        raise ValueError("A pattern can't contain spaces. Paste one per line to add several.")
    text, scheme = raw, None
    if "://" in text:
        scheme, text = text.split("://", 1)
        scheme = scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("Only http:// and https:// URLs can be scope rules.")
    net = _as_network(text)
    if net is not None:
        if net.prefixlen < (8 if net.version == 4 else 32):
            raise ValueError(f"/{net.prefixlen} is far too broad for a scope rule.")
        norm = (f"{scheme}://" if scheme else "") + str(net)
        return {"pattern": norm, "kind": "cidr"}
    head = re.split(r"[?#]", text, maxsplit=1)[0]
    if head != text and ("/" in head or "." in head):
        text = head   # a rule's ?query or #fragment never matches, so drop it
    hostport, slash, path = text.partition("/")
    if slash and path == "":
        slash = ""   # https://example.com/ means the whole site, same as https://example.com
    if hostport.startswith("["):
        host, _, rest = hostport[1:].partition("]")
        port_s = rest[1:] if rest.startswith(":") else ""
        if rest and not rest.startswith(":"):
            raise ValueError("Write an IPv6 address with a port as [2001:db8::1]:8443.")
    elif hostport.count(":") > 1:
        host, port_s = hostport, ""
    else:
        host, _, port_s = hostport.partition(":")
    host = host.lower()
    if host.endswith(".") and host.rstrip(".") and not host.endswith(".."):
        host = host[:-1]   # example.com. is the fully qualified form of example.com
    host = _idna(host)
    if not host:
        raise ValueError("The pattern needs a host, e.g. example.com.")
    if hostport.count(":") == 1 or (hostport.startswith("[") and port_s):
        if not port_s.isdigit() or not 0 < int(port_s) < 65536:
            raise ValueError("The port must be a number from 1 to 65535.")
    kind = "domain"
    try:
        ipaddress.ip_address(host)
        kind = "ip"
    except ValueError:
        if not _HOST_CHARS.match(host):
            raise ValueError("A host can only use letters, digits, dots, hyphens and * wildcards.")
        if re.search(r"(^|\.)[0-9-]+$", host) and host != "localhost":
            raise ValueError("That isn't an IP address or a host name. Write an IP range as CIDR "
                             "blocks, e.g. 192.0.2.0/24.")
        if host.strip("*.") == "":
            if block and host == "*" and slash and path.strip("*/"):
                return {"pattern": f"*/{path}", "kind": "url"}
            raise ValueError("That wildcard would match every host on the internet.")
        if "*" in host and block:
            kind = "wildcard"
        elif "*" in host:
            kind = "wildcard"
            concrete = [label for label in host.split(".") if label and "*" not in label]
            if (len(concrete) < 2 and host.rstrip("*.").split(".")[-1] != "localhost") or \
                    ".".join(concrete) in _SHARED_SUFFIXES:
                raise ValueError(f"{host} is too broad (it could cover a whole top-level domain). "
                                 "Use the program's own domain, e.g. *.example.com.")
        if ".." in host or host.startswith(".") or host.endswith("."):
            raise ValueError("That host has an empty label "
                             "(two dots in a row, or a leading or trailing dot).")
    if scheme or slash:
        kind = "url"
    host_out = f"[{host}]" if ":" in host else host
    norm = ((f"{scheme}://" if scheme else "") + host_out
            + (f":{port_s}" if port_s else "") + (f"/{path}" if slash else ""))
    return {"pattern": norm, "kind": kind}


_NO_RULES = ("no in-scope rules yet "
             "(add one in the dashboard's Scope view or: mewtwo scope add <pattern>)")
_NOT_COVERED = "not covered by any in-scope rule"


@dataclass
class Scope:
    allow: list[Rule] = field(default_factory=list)
    deny: list[Rule] = field(default_factory=list)

    @classmethod
    def from_patterns(cls, in_scope: list[str], out_of_scope: list[str] = ()) -> "Scope":
        return cls([Rule.parse(p) for p in in_scope if p.strip()], [Rule.parse(p) for p in out_of_scope if p.strip()])

    def check(self, url: str) -> tuple[bool, str]:
        """Is ``url`` in scope, and why. Uses the compiled Rust matcher when the ``mewtwo_fast``
        extension is installed; the Python matcher below stays the reference, and answers
        whenever the Rust one can't (see ``_check_fast``)."""
        fast = _check_fast(self, url)
        return fast if fast is not None else self._check_python(url)

    def _check_python(self, url: str) -> tuple[bool, str]:
        for r in self.deny:
            if r.matches(url):
                return False, f"out of scope (rule: {r.raw})"
        if not self.allow:
            return False, _NO_RULES
        for r in self.allow:
            if r.matches(url):
                return True, f"in scope (rule: {r.raw})"
        return False, _NOT_COVERED

    def allows(self, url: str) -> bool:
        return self.check(url)[0]


def _rule_spec(r: Rule):
    """A rule as the Rust ScopeMatcher takes it."""
    net = (r.net.version, int(r.net.network_address), int(r.net.netmask)) if r.net is not None else None
    port = r.port if r.port is None or r.port <= 65535 else -1   # never equal to a real port
    return (r.scheme, net, r.host, port, r.path)


def _fast_matcher(scope: Scope):
    """(compiled matcher, has IP-range rules) for these rules, or None to use Python. Rebuilt if the rule lists
    change; a scope Rust can't compile exactly stays on the Python matcher."""
    from . import fast

    mod = fast.load()
    if mod is None:
        return None
    key = (tuple(scope.allow), tuple(scope.deny))
    cached = scope.__dict__.get("_fast_cache")
    if cached is not None and cached[0] == key:
        return cached[1]
    try:
        matcher = mod.ScopeMatcher([_rule_spec(r) for r in scope.deny], [_rule_spec(r) for r in scope.allow])
    except (ValueError, TypeError, OverflowError, UnicodeEncodeError):
        matcher = None
    has_net = any(r.net is not None for r in (*scope.allow, *scope.deny))
    scope.__dict__["_fast_cache"] = (key, (matcher, has_net) if matcher is not None else None)
    return scope.__dict__["_fast_cache"][1]


def _check_fast(scope: Scope, url: str) -> tuple[bool, str] | None:
    """``Scope.check`` through the Rust matcher, or None when Python must answer.

    The URL is parsed here, once, with the same ``urlparse`` calls ``Rule.matches`` makes, so
    Rust sees exactly what Python would. Anything unusual (a URL ``urlparse`` rejects, a port
    that doesn't parse, text that can't cross into Rust) goes to the Python matcher, so the two
    always give the same answer and raise the same errors."""
    compiled = _fast_matcher(scope)
    if compiled is None:
        return None
    matcher, has_net = compiled
    try:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        ip = None
        # Only IP-range rules look at the address. An IPv4 address starts with a digit and an
        # IPv6 one has a colon, so other hosts skip the (slow, raising) parse.
        if has_net and (":" in host or host[:1].isdigit()):
            try:
                addr = ipaddress.ip_address(host)
                ip = (addr.version, int(addr))
            except ValueError:
                ip = None
        try:
            port = u.port or (443 if u.scheme == "https" else 80)
        except ValueError:
            port = None
        code, idx = matcher.check(u.scheme, host, ip, port, u.path or "/")
    except Exception:
        return None
    if code == 0:
        return False, f"out of scope (rule: {scope.deny[idx].raw})"
    if code == 1:
        return True, f"in scope (rule: {scope.allow[idx].raw})"
    if code == 2:
        return False, _NO_RULES
    if code == 3:
        return False, _NOT_COVERED
    return None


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


# ---------------------------------------------------------------------------
# Adaptive pacing: read the target's pushback and slow down within the rate cap
# ---------------------------------------------------------------------------

# A WAF block/challenge page served with a 403 usually names the vendor in its body. These markers are
# only consulted for 4xx/5xx responses (a scan backing off on them only ever slows, never speeds up),
# so a false positive costs a little speed, never scope or safety.
_WAF_BODY = re.compile(
    rb"cf-mitigated|cloudflare|attention required|just a moment|/cdn-cgi/challenge|"
    rb"access denied|request (?:blocked|unsuccessful)|akamai|incap(?:sula)?_|_incapsula_|"
    rb"sucuri|datadome|captcha-delivery|px-captcha|perimeterx|please enable (?:cookies|javascript)|"
    rb"unusual traffic|automated traffic|rate limited|too many requests|you have been blocked",
    re.I,
)

MIN_BACKOFF_STEP = 0.5     # a backoff adds at least this many seconds, even at a high rate
MAX_RETRY_AFTER = 300.0    # honour a server's Retry-After up to this long, no further
SLOW_FACTOR = 4.0          # a request this many times slower than the running baseline is a "slowdown"
SLOW_MIN_SECONDS = 1.0     # ...but only if it also took at least this long in absolute terms
LATENCY_ALPHA = 0.3        # EWMA weight for the latency baseline
RECOVER_AFTER = 5          # clean responses in a row before pacing eases back toward the cap


def retry_after_seconds(headers) -> float | None:
    """Parse a Retry-After header to seconds (a count or an HTTP-date), or None.

    A past or unparseable date yields 0.0 / None; a huge value is left to the caller to clamp."""
    hl = {k.lower(): v for k, v in (headers.items() if hasattr(headers, "items") else dict(headers).items())}
    raw = hl.get("retry-after")
    if not raw:
        return None
    raw = raw.strip()
    if raw.isdigit():
        return float(raw)
    try:
        from email.utils import parsedate_to_datetime
        when = parsedate_to_datetime(raw)
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError):
        return None


def classify_response(status: int, headers, body: bytes = b"") -> str:
    """Name what a response says about pacing: ``throttled``, ``challenge`` or ``ok``.

    Conservative on purpose. A bare 403/401 is treated as ``ok`` (it is far more often ordinary
    authorization than a WAF), so pacing does not crawl to a halt on a target full of forbidden
    endpoints. Only specific WAF markers, a 429, or a 503 move it off ``ok``. Retry-After is handled
    separately by the pacer and honoured whatever this returns."""
    hl = {k.lower(): (v or "") for k, v in (headers.items() if hasattr(headers, "items") else dict(headers).items())}
    server = hl.get("server", "").lower()
    if hl.get("cf-mitigated", "").lower() == "challenge":
        return "challenge"
    if "x-sucuri-block" in hl:
        return "challenge"
    if status == 429:
        return "throttled"
    if status == 503:
        # 503 behind a WAF is usually a challenge/overload page; either way, ease off.
        return "challenge" if (body and _WAF_BODY.search(body[:4096])) else "throttled"
    if status == 403:
        if "akamaighost" in server:
            return "challenge"
        if "x-datadome" in hl:                                   # DataDome
            return "challenge"
        if "x-iinfo" in hl or hl.get("x-cdn", "").lower() == "incapsula":  # Imperva/Incapsula
            return "challenge"
        if body and _WAF_BODY.search(body[:4096]):
            return "challenge"
    return "ok"


class Pacer:
    """Adaptive backoff layered on top of the rate limiter's hard floor.

    The rate limiter fixes the fastest Mewtwo will ever go: one request every ``1/rate`` seconds. The
    pacer only ever *adds* to that spacing — never subtracts — when a target pushes back (HTTP 429, a
    Retry-After header, a WAF challenge/block page, or a sudden rise in latency), and it eases back
    toward the floor once the target is healthy again. It cannot send faster than the configured rate:
    pacing slows within the cap, it never loosens it.

    Backoff is multiplicative (fast to react); recovery is additive and only after a run of clean
    responses (slow to trust), the classic AIMD shape. A Retry-After header is honoured as a hard
    pause until the stated time. Thread-safe, and shared process-wide via the active ``Policy`` so a
    429 seen on one request path slows every path."""

    def __init__(self, rate: float, *, enabled: bool = True, max_interval: float = 30.0,
                 limiter: "RateLimiter | None" = None):
        self.limiter = limiter if limiter is not None else RateLimiter(rate)
        self.base = self.limiter.interval            # the rate cap's spacing; the floor pacing never undercuts
        self.enabled = enabled
        self.max_extra = max(0.0, max_interval - self.base)
        self._extra = 0.0                            # added spacing, always >= 0, so interval >= base
        self._penalty_until = 0.0                    # monotonic time a Retry-After pause lifts
        self._next = 0.0
        self._clean = 0
        self._latency: float | None = None
        self._lock = threading.Lock()

    @property
    def extra(self) -> float:
        """Current extra spacing (seconds) pacing has added on top of the rate cap. 0 == at the cap."""
        return self._extra

    def reserve(self) -> float:
        """Reserve the next send slot and return how long to wait. Spacing is ``base + extra`` (never
        below ``base``), and no slot starts before any active Retry-After pause has lifted."""
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next, self._penalty_until)
            self._next = start + self.base + max(0.0, self._extra)
            return start - now

    def observe(self, status: int, headers, *, latency: float | None = None, body: bytes = b"") -> str:
        """Feed one response back in and adjust pacing. Returns the signal acted on
        (``throttled`` / ``challenge`` / ``slow`` / ``ok`` / ``off``)."""
        if not self.enabled:
            return "off"
        signal = classify_response(status, headers, body)
        retry = retry_after_seconds(headers)
        with self._lock:
            now = time.monotonic()
            if retry is not None:
                self._penalty_until = max(self._penalty_until, now + min(retry, MAX_RETRY_AFTER))
            if signal in ("throttled", "challenge") or retry is not None:
                self._backoff(hard=True)
                self._clean = 0
                return signal if signal != "ok" else "throttled"
            # signal == "ok": watch latency (target requests only) for a quieter "slow down" hint.
            slow = False
            if latency is not None:
                if (self._latency is not None and latency > self._latency * SLOW_FACTOR
                        and latency >= SLOW_MIN_SECONDS):
                    slow = True
                self._latency = latency if self._latency is None \
                    else (1 - LATENCY_ALPHA) * self._latency + LATENCY_ALPHA * latency
            if slow:
                self._backoff(hard=False)
                self._clean = 0
                return "slow"
            self._recover()
            return "ok"

    def _backoff(self, *, hard: bool) -> None:
        if self.max_extra <= 0:
            return
        step = max(self.base, MIN_BACKOFF_STEP)
        if hard:
            self._extra = min(self.max_extra, self._extra * 2 if self._extra > 0 else step)
        else:
            self._extra = min(self.max_extra, self._extra + step)

    def _recover(self) -> None:
        self._clean += 1
        if self._extra > 0 and self._clean >= RECOVER_AFTER:
            self._clean = 0
            self._extra = max(0.0, self._extra - max(self.base, MIN_BACKOFF_STEP))


@dataclass
class Policy:
    scope: Scope
    rate: float = DEFAULT_RATE
    headers: dict[str, str] = field(default_factory=dict)
    dry_run: bool = False
    log_path: Path | None = None
    limiter: RateLimiter = field(init=False)
    pacer: Pacer = field(init=False)

    def __post_init__(self):
        from . import config

        self.limiter = RateLimiter(self.rate)
        self.pacer = Pacer(
            self.rate,
            enabled=config.pacing(),
            max_interval=config.max_pace_interval(),
            limiter=self.limiter,
        )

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
    def __init__(self, pol: Policy, passive: bool = False, verify: bool = False,
                 hosts: set[str] | None = None, kind: str = "passive source"):
        self.pol = pol
        self.passive = passive
        self.verify = verify
        self.hosts = hosts if hosts is not None else PASSIVE_HOSTS
        self.kind = kind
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
            ok = (request.url.host or "").lower() in self.hosts
            reason = self.kind if ok else f"not an allowed {self.kind}"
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

        wait = self.pol.pacer.reserve()
        if wait > 0:
            await asyncio.sleep(wait)
        start = time.monotonic()
        resp = await self._transport(request.url).handle_async_request(request)
        latency = time.monotonic() - start
        # Peek the body only on push-back statuses, so a WAF block page (often a 403/503 that names the
        # vendor in its body) is recognised. aread() caches the content, so the caller still reads it.
        body = b""
        if resp.status_code in (403, 429, 503):
            try:
                body = await resp.aread()
            except Exception:
                body = b""
        signal = self.pol.pacer.observe(
            resp.status_code, resp.headers,
            latency=None if self.passive else latency,
            body=body,
        )
        entry = dict(action="sent", method=request.method, url=url,
                     status=resp.status_code, passive=self.passive)
        if signal not in ("ok", "off"):
            entry["pace"] = signal
        if self.pol.pacer.extra > 0:
            entry["backoff"] = round(self.pol.pacer.extra, 2)
        self.pol.log(**entry)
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
    auth: httpx.Auth | None = None,
) -> httpx.AsyncClient:
    """HTTP client for target traffic. Every request is scope-checked, rate-limited, logged.

    ``auth`` is an optional ``httpx.Auth`` (see ``mewtwo.modules.auth.session.ScopedAuth``) that adds
    an authenticated session's credentials to in-scope requests. It runs around this transport, so a
    request it builds is still scope-checked and logged before anything is sent; it never changes the
    scope the guard enforces.
    """
    p = pol or policy()
    return httpx.AsyncClient(
        transport=GuardTransport(p),
        timeout=httpx.Timeout(timeout),
        follow_redirects=follow_redirects,
        headers={"User-Agent": DEFAULT_UA, **(headers or {})},
        auth=auth,
    )


@contextlib.asynccontextmanager
async def shared_client(existing: httpx.AsyncClient | None = None, **kwargs):
    """Use ``existing`` if a caller passed one in, else open a guarded client for this block.

    One client for a whole step (a crawl, a JS sweep, liveness probes) keeps connections alive
    between requests, so each request no longer pays a fresh TCP and TLS handshake. Every request
    still goes through the guard: the client is always one made by ``client()``."""
    if existing is not None:
        yield existing
    else:
        async with client(**kwargs) as c:
            yield c


def passive_client(*, timeout: float = 30.0, pol: Policy | None = None) -> httpx.AsyncClient:
    """HTTP client for passive OSINT sources only (see PASSIVE_HOSTS). Never reaches the target."""
    p = pol or policy()
    return httpx.AsyncClient(
        transport=GuardTransport(p, passive=True, verify=True),
        timeout=httpx.Timeout(timeout),
        follow_redirects=True,
        headers={"User-Agent": "mewtwo-recon"},
    )


def platform_client(*, timeout: float = 30.0, pol: Policy | None = None) -> httpx.AsyncClient:
    """HTTP client for the bug bounty platforms' APIs (see PLATFORM_HOSTS), used to import scope.

    Never reaches a target. Requests are logged like any other (the URL only, never headers, so an
    API token is not written to the log) and ``--dry-run`` stops them too.
    """
    p = pol or policy()
    return httpx.AsyncClient(
        transport=GuardTransport(p, passive=True, verify=True, hosts=PLATFORM_HOSTS,
                                 kind="platform API"),
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
        headers={"User-Agent": "mewtwo-scope-import", "Accept": "application/json"},
    )

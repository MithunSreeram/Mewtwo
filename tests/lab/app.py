"""Deliberately vulnerable lab app for Mewtwo's tests. Binds to 127.0.0.1 only; never expose it.

Each route is one known case, so tests can assert exactly what Mewtwo should and should not find:
  /search?q=   reflected XSS (unescaped)            -> must be found
  /safe?q=     HTML-escaped reflection              -> must NOT be reported as XSS (fixed in v0.4)
  /go?next=    open redirect                        -> must be found
  /api/user?id= JSON response that echoes the id    -> not XSS (JSON), IDOR candidate later
  /file?name=  path traversal ("..")                -> must be found (v0.4)
  /app.js      fake AWS-style key + an API route     -> JS secret + endpoint
  /item?id=    SQL error when the id contains a quote -> SQLi (error-based) must be found
  /docs?topic= page that always mentions SQLSTATE     -> must NOT be reported as SQLi (baseline)
  /link?to=    value escaped into href="..."           -> javascript: URL XSS must be found
  /greet?name= name rendered through a tiny template    -> SSTI ({{7*7}} -> 49); no scripted check for it

Logged-in area (Cookie: session=alice | bob | admin). Alice owns order 1 / profile 1, bob owns 2:
  /api/orders?id=   any logged-in user reads any order         -> IDOR must be found
  /api/me           your own profile                            -> different per user: no finding
  /api/profile?id=  checks ownership (403 for others)           -> denied: no finding
  /admin/users      should be admin-only, but any login works   -> broken access control must be found
  /public/news      same for everyone, even logged out          -> public: no finding

Pacing test endpoints (no vuln; they exercise WAF / rate-limit-aware backoff):
  /throttle?block=K  429 (Retry-After: 0) for the first K hits, then 200; ?reset=1 clears the counter
  /status?code=&retry=&cf=&body=  returns exactly the status/headers asked for (stateless)
  /waf               403 Cloudflare-style challenge page (cf-mitigated: challenge)
  /slow?ms=N         sleeps N ms, then 200
"""
from __future__ import annotations

import html
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

INDEX = (
    '<a href="/search?q=hello">search</a> <a href="/safe?q=hi">safe</a> <a href="/go?next=/">go</a> '
    '<a href="/api/user?id=1">user</a> <a href="/file?name=a.txt">file</a> <a href="/item?id=7">item</a> '
    '<a href="/docs?topic=errors">docs</a> <a href="/link?to=/home">link</a> <a href="/greet?name=friend">greet</a><script src="/app.js"></script>'
)


_TEMPLATE = re.compile(r"\{\{\s*(-?\d{1,6})\s*([*+\-])\s*(-?\d{1,6})\s*\}\}")


def _render_template(text: str) -> str:
    """A deliberately injectable mini-template: evaluates {{ int OP int }} and echoes it back.
    Only + - * on two bounded integers, so there is no real code execution, just enough to prove SSTI."""
    def ev(m: "re.Match") -> str:
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str({"+": a + b, "-": a - b, "*": a * b}[op])
    return _TEMPLATE.sub(ev, text)


USERS = {
    "alice": {"id": "1", "name": "alice", "email": "alice@example.test", "role": "user"},
    "bob": {"id": "2", "name": "bob", "email": "bob@example.test", "role": "user"},
    "admin": {"id": "3", "name": "admin", "email": "admin@example.test", "role": "admin"},
}
ORDERS = {
    "1": {"order": "1", "owner": "alice", "item": "Keyboard", "address": "1 Alice Street"},
    "2": {"order": "2", "owner": "bob", "item": "Mouse", "address": "2 Bob Road"},
}

# Counter for /throttle, so a test can make the first K requests get a 429 and the rest a 200.
_throttle = {"n": 0}
_throttle_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, code: int, body: str, ctype: str = "text/html", headers: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def _user(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "session" and v in USERS:
                return v
        return None

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        user = self._user()
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/":
            self._send(200, INDEX)
        elif u.path == "/search":
            self._send(200, f"<p>Results for {q.get('q', '')}</p>")
        elif u.path == "/safe":
            self._send(200, f"<p>Results for {html.escape(q.get('q', ''))}</p>")
        elif u.path == "/go":
            self._send(302, "", headers={"Location": q.get("next", "/")})
        elif u.path == "/api/user":
            uid = q.get("id", "1")
            self._send(200, '{"id": "%s", "email": "user%s@example.test"}' % (uid, uid), "application/json")
        elif u.path == "/file":
            leaked = ".." in q.get("name", "")
            self._send(200, "root:x:0:0:root:/root:/bin/bash" if leaked else "file a", "text/plain")
        elif u.path == "/item":
            iid = q.get("id", "7")
            if "'" in iid or '"' in iid:
                self._send(500, "<p>You have an error in your SQL syntax near '%s'</p>" % html.escape(iid))
            else:
                self._send(200, f"<p>Item {html.escape(iid)}</p>")
        elif u.path == "/docs":
            self._send(200, f"<h1>{html.escape(q.get('topic', ''))}</h1><p>Common errors: SQLSTATE[42000] means a syntax problem.</p>")
        elif u.path == "/link":
            self._send(200, f'<a href="{html.escape(q.get("to", "/"))}">continue</a>')
        elif u.path == "/greet":
            # Name is rendered through the mini-template, so {{7*7}} comes back as 49 (SSTI).
            self._send(200, f"<p>Hello {_render_template(q.get('name', 'guest'))}</p>")
        elif u.path == "/api/orders":
            if not user:
                return self._send(401, '{"error": "login required"}', "application/json")
            oid = q.get("id", "1")
            order = ORDERS.get(oid)
            if not order:
                return self._send(404, '{"error": "no such order"}', "application/json")
            self._send(200, json.dumps(order), "application/json")  # BUG: no owner check
        elif u.path == "/api/me":
            if not user:
                return self._send(401, '{"error": "login required"}', "application/json")
            self._send(200, json.dumps(USERS[user]), "application/json")
        elif u.path == "/api/profile":
            if not user:
                return self._send(401, '{"error": "login required"}', "application/json")
            pid = q.get("id", "")
            if USERS[user]["id"] != pid:
                return self._send(403, '{"error": "forbidden"}', "application/json")
            self._send(200, json.dumps(USERS[user]), "application/json")
        elif u.path == "/admin/users":
            if not user:  # BUG: should also require role == admin
                return self._send(302, "", headers={"Location": "/login"})
            self._send(200, json.dumps(list(USERS.values())), "application/json")
        elif u.path == "/public/news":
            self._send(200, "<h1>News</h1><p>Mewtwo lab is open.</p>")
        elif u.path == "/app.js":
            self._send(200, 'const API_KEY="AKIAABCDEFGHIJKLMNOP"; fetch("/api/user?id=1")', "application/javascript")
        elif u.path == "/throttle":
            if q.get("reset"):
                with _throttle_lock:
                    _throttle["n"] = 0
                return self._send(200, "reset", "text/plain")
            block = int(q.get("block", "3"))
            with _throttle_lock:
                _throttle["n"] += 1
                cur = _throttle["n"]
            if cur <= block:
                return self._send(429, '{"error": "slow down"}', "application/json",
                                  {"Retry-After": q.get("retry", "0")})
            self._send(200, '{"ok": true}', "application/json")
        elif u.path == "/status":
            headers = {}
            if q.get("retry") is not None:
                headers["Retry-After"] = q["retry"]
            if q.get("cf"):
                headers["cf-mitigated"] = q["cf"]
            self._send(int(q.get("code", "200")), q.get("body") or "ok", "text/plain", headers)
        elif u.path == "/waf":
            self._send(403,
                       "<html><head><title>Attention Required! | Cloudflare</title></head>"
                       "<body>Sorry, you have been blocked.</body></html>",
                       "text/html", {"cf-mitigated": "challenge", "Server": "cloudflare"})
        elif u.path == "/slow":
            import time as _time
            _time.sleep(int(q.get("ms", "0")) / 1000.0)
            self._send(200, "slow ok", "text/plain")
        else:
            self._send(404, "not found")


def start(port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    """Start the lab on 127.0.0.1 (random free port by default). Returns (server, 'host:port')."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"127.0.0.1:{server.server_address[1]}"


if __name__ == "__main__":
    srv, addr = start(8088)
    print(f"Mewtwo lab running on http://{addr}  (Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()

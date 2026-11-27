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
"""
from __future__ import annotations

import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

INDEX = (
    '<a href="/search?q=hello">search</a> <a href="/safe?q=hi">safe</a> <a href="/go?next=/">go</a> '
    '<a href="/api/user?id=1">user</a> <a href="/file?name=a.txt">file</a> <a href="/item?id=7">item</a> '
    '<a href="/docs?topic=errors">docs</a> <a href="/link?to=/home">link</a><script src="/app.js"></script>'
)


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

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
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
        elif u.path == "/app.js":
            self._send(200, 'const API_KEY="AKIAABCDEFGHIJKLMNOP"; fetch("/api/user?id=1")', "application/javascript")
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

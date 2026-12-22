"""The Rust speed-ups (mewtwo_fast) must give exactly the answers the Python code gives.

The Python code is the reference. Each test runs both on the same inputs, many of them random
(with fixed seeds, so a failure can be replayed), and fails on any difference. Tests that need the
extension are skipped when it isn't installed; the fallback tests always run.
"""
from __future__ import annotations

import contextlib
import fnmatch
import os
import random
import re
import time
from pathlib import Path

import pytest

from mewtwo import fast, guard
from mewtwo.modules.recon import crawler, js_analyzer

needs_rust = pytest.mark.skipif(not fast.available(), reason="mewtwo_fast is not installed")
FIXTURES = Path(__file__).parent / "fixtures" / "scope"


@contextlib.contextmanager
def python_only():
    """Run the block with the Rust extension switched off."""
    old = os.environ.get("MEWTWO_NO_RUST")
    os.environ["MEWTWO_NO_RUST"] = "1"
    try:
        yield
    finally:
        if old is None:
            del os.environ["MEWTWO_NO_RUST"]
        else:
            os.environ["MEWTWO_NO_RUST"] = old


def outcome(fn, *args):
    """The return value, or the exception type and message, so raising counts as an answer."""
    try:
        return ("ok", fn(*args))
    except Exception as e:  # noqa: BLE001
        return ("raised", type(e).__name__, str(e))


# ---------------------------------------------------------------------------
# fnmatch
# ---------------------------------------------------------------------------

@needs_rust
@pytest.mark.parametrize("seed", range(4))
def test_glob_matches_fnmatch(seed):
    import mewtwo_fast

    rnd = random.Random(seed)
    pattern_chars = "ab-!^[]\\*?&~|z.é\u0130/:"
    text_chars = "ab-!^[]\\&~|z.\nAé\u0130/:"
    for _ in range(25_000):
        pat = "".join(rnd.choice(pattern_chars) for _ in range(rnd.randint(0, 9)))
        text = "".join(rnd.choice(text_chars) for _ in range(rnd.randint(0, 7)))
        want = outcome(fnmatch.fnmatchcase, text, pat)
        got = outcome(mewtwo_fast.glob_match, pat, text)
        if want[0] == "raised":
            # Python raising must never become an answer in Rust: the guard would then decide
            # where the Python guard raised.
            assert got[0] == "raised", (pat, text, want, got)
        else:
            assert got == want, (pat, text, want, got)


# ---------------------------------------------------------------------------
# Scope matcher
# ---------------------------------------------------------------------------

def _fixture_scopes() -> list[tuple[list[str], list[str]]]:
    from mewtwo import scope_import

    scopes = []
    for path in sorted(FIXTURES.iterdir()):
        if path.suffix not in (".csv", ".json"):
            continue
        platform = "hackerone" if path.name.startswith("hackerone") else "bugcrowd"
        try:
            res = scope_import.parse_text(platform, path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        items = scope_import.classify(res.items, platform)
        allow = [it.pattern for it in items if it.action == "in" and it.pattern]
        deny = [it.pattern for it in items if it.action == "out" and it.pattern]
        if allow or deny:
            scopes.append((allow, deny))
    return scopes


HAND_MADE = [
    (["example.com", "*.example.com", "api.example.com:8443", "https://example.com/admin*",
      "203.0.113.0/24", "2001:db8::/32", "10.0.0.7", "[2001:db8::1]:8443", "shop.example.com/api/*"],
     ["admin.example.com", "*.internal.example.com", "example.com/logout", "203.0.113.9",
      "http://*.example.com", "*/xmlrpc.php"]),
    (["*.a[bc]d.test", "x?y.test", "[!q]*.test", "dev*.games.test", "status.*.acme.test",
      "*eats.acme.test", "acme.*", "localhost", "*.localhost"], ["[z-a].test", "*.[!a-m]*.test"]),
    ([], ["example.com"]),
    ([], []),
    (["192.0.2.0/24"], []),
]


def _random_rules(rnd: random.Random, n: int) -> list[str]:
    labels = ["a", "b", "api", "www", "*", "x?", "[ab]", "[!a]", "dev*", "test", "example", "é"]
    out = []
    for _ in range(n):
        host = ".".join(rnd.choice(labels) for _ in range(rnd.randint(1, 3))) + rnd.choice([".test", ".com", ""])
        if rnd.random() < 0.15:
            host = rnd.choice(["10.0.0.0/8", "192.168.1.0/24", "2001:db8::/48", "127.0.0.1", "::1"])
        rule = host
        if rnd.random() < 0.3:
            rule += f":{rnd.choice([80, 443, 8080, 8443, 99999, 0])}"
        if rnd.random() < 0.3:
            rule += rnd.choice(["/api/*", "/admin", "/a?c", "/[ab]*", "/", "/*"])
        if rnd.random() < 0.2:
            rule = rnd.choice(["http://", "https://", "HTTPS://"]) + rule
        out.append(rule)
    return out


def _random_url(rnd: random.Random) -> str:
    hosts = ["example.com", "www.example.com", "admin.example.com", "api.example.com", "EXAMPLE.COM",
             "a.abd.test", "a.acd.test", "xay.test", "q1.test", "devx.games.test", "status.x.acme.test",
             "ubereats.acme.test", "acme.org", "localhost", "203.0.113.9", "203.0.113.10", "10.1.2.3",
             "[2001:db8::1]", "[2001:db8:0:1::5]", "[fe80::1%25eth0]", "192.0.2.255", "127.0.0.1",
             "münchen.test", "xn--mnchen-3ya.test", "", "api.test", "b.é.test", "a.b.example.com",
             "[::ffff:10.1.2.3]", "010.1.2.3", "a..b", "[not-ipv6]", "x.internal.example.com"]
    schemes = ["http", "https", "HTTP", "ftp", ""]
    ports = ["", ":80", ":443", ":8443", ":8080", ":0", ":65535", ":65536", ":99999", ":abc", ":", ": 80"]
    paths = ["", "/", "/admin", "/administrator", "/api/v1", "/logout", "/xmlrpc.php", "/a\nb", "/abc",
             "/%2e%2e/", "/b/../admin", "/é"]
    host = rnd.choice(hosts)
    userinfo = rnd.choice(["", "", "", "user@", "user:pw@", "evil.test@"])
    scheme = rnd.choice(schemes)
    tail = rnd.choice(["", "", "?q=1", "#frag", "?a=example.com"])
    prefix = f"{scheme}://" if scheme else rnd.choice(["//", ""])
    return f"{prefix}{userinfo}{host}{rnd.choice(ports)}{rnd.choice(paths)}{tail}"


def _assert_same(scope: guard.Scope, urls: list[str]) -> int:
    asked_python = 0
    for url in urls:
        want = outcome(scope._check_python, url)
        got = outcome(scope.check, url)
        assert got == want, (url, want, got, [r.raw for r in scope.allow], [r.raw for r in scope.deny])
        if guard._check_fast(scope, url) is None:
            asked_python += 1
    return asked_python


@needs_rust
def test_scope_matcher_matches_python_on_imported_and_hand_made_scopes():
    rnd = random.Random(7)
    urls = [_random_url(rnd) for _ in range(4_000)]
    scopes = _fixture_scopes() + HAND_MADE
    assert len(scopes) >= 8
    for allow, deny in scopes:
        scope = guard.Scope.from_patterns(allow, deny)
        assert guard._fast_matcher(scope) is not None or not (allow or deny), (allow, deny)
        _assert_same(scope, urls)


@needs_rust
@pytest.mark.parametrize("seed", range(6))
def test_scope_matcher_matches_python_on_random_scopes(seed):
    rnd = random.Random(1000 + seed)
    for _ in range(20):
        scope = guard.Scope.from_patterns(_random_rules(rnd, rnd.randint(0, 12)),
                                          _random_rules(rnd, rnd.randint(0, 5)))
        _assert_same(scope, [_random_url(rnd) for _ in range(500)])


@needs_rust
def test_scope_matcher_notices_changed_rules():
    scope = guard.Scope.from_patterns(["example.com"])
    assert scope.allows("https://example.com/")
    scope.allow[0] = guard.Rule.parse("other.test")   # edited in place
    assert not scope.allows("https://example.com/")
    assert scope.allows("https://other.test/")


@needs_rust
def test_scope_matcher_is_faster_on_a_big_scope():
    rnd = random.Random(3)
    allow = [f"*.app{i}.example.com" for i in range(250)] + [f"203.0.{i}.0/24" for i in range(40)]
    deny = [f"admin.app{i}.example.com" for i in range(0, 250, 10)]
    scope = guard.Scope.from_patterns(allow, deny)
    urls = [f"https://x.app{rnd.randrange(400)}.example.com/p" for _ in range(2_000)]
    _assert_same(scope, urls[:200])

    def timed(fn):
        start = time.perf_counter()
        for u in urls:
            fn(u)
        return time.perf_counter() - start

    rust, python = timed(scope.check), timed(scope._check_python)
    assert rust < python / 3, (rust, python)


# ---------------------------------------------------------------------------
# JS and HTML content scan
# ---------------------------------------------------------------------------

SECRETS = [
    'apiKey: "AbCdEfGhIjKlMnOpQrStUvWx"', "AKIAABCDEFGHIJKLMNOP", 'aws_secret="' + "A" * 40 + '"',
    "AIza" + "B" * 35, "sk_live_" + "c" * 26, "eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl",
    "-----BEGIN RSA PRIVATE KEY-----", "password: 'hunter2hunter2'", 'token = "abcdefghijklmnopqrstu.v"',
    "baseUrl: '/api/v2/users'", "http://10.0.0.5/admin", "http://172.20.1.1:8080/x",
    "https://hooks.slack.com/services/TABC/BDEF/xyz123", "ghp_" + "d" * 36, "0123456789abcdef" * 2 + "-us12",
    'fetch("/api/orders")', "import x from '/static/app.js'", 'axios.get("/v1/me?x=1")',
    "require('/lib/util')", "API_KEY = 'ShortOne'", "PASSWORD:\u2003'spaced out'", "Token:\x1c'x'",
]
NOISE = ["var a=1;", "function f(){return 2}", ";", "\n", " ", "/*c*/", "'", '"', ":", "=", "/",
         "\u0130", "\u0131", "\u212a", "\u017f", "é", "\x1d", "\u3000", "\u00a0", "٣", "𝟘", "fetch(", "(",
         "import", "Api", "KEY", "ſecret", "K"]


def _random_js(rnd: random.Random) -> str:
    parts = []
    for _ in range(rnd.randint(1, 60)):
        parts.append(rnd.choice(SECRETS) if rnd.random() < 0.3 else rnd.choice(NOISE))
    return "".join(parts)


def _scan_both(text: str):
    with python_only():
        want = js_analyzer.raw_matches(text)
    return want, js_analyzer.raw_matches(text)


@needs_rust
@pytest.mark.parametrize("seed", range(5))
def test_js_scan_matches_python(seed):
    rnd = random.Random(seed)
    for _ in range(800):
        text = _random_js(rnd)
        want, got = _scan_both(text)
        assert got == want, text


@needs_rust
def test_js_scan_uses_rust_for_ordinary_text_and_python_for_odd_case_folding():
    plain = 'apiKey: "AbCdEfGhIjKlMnOpQrStUvWx"'
    assert js_analyzer._BANK.usable_for(plain) is not None
    # Python's re matches dotless/dotted i under IGNORECASE; the regex crate doesn't, so such
    # text is scanned in Python and gives Python's answer.
    odd = 'AP\u0130Key: "AbCdEfGhIjKlMnOpQrStUvWx"'
    assert js_analyzer._BANK.usable_for(odd) is None
    want, got = _scan_both(odd)
    assert got == want and got[0], got


@needs_rust
def test_js_scan_is_not_stalled_by_hostile_js():
    # Thousands of fetch( calls and no semicolon: Python's [^;]* backtracks for seconds on this.
    hostile = 'fetch(a,"x")' * 9_000
    start = time.perf_counter()
    hits, paths = js_analyzer.raw_matches(hostile)
    assert time.perf_counter() - start < 1.0
    assert paths == []


def _random_html(rnd: random.Random) -> str:
    bits = ['<a href="/x">', "<a href='/y?z=1'>", '<A HREF="#top">', "<a href=\"\">", '<link href="/s.css">',
            '<form action="/login" method=post><input name="user"><INPUT type=password name=\'pw\'></form>',
            "<form ACTION='' ><input name=q></form>", '<form id=f action="/s">\n<input name="a">\n</form>',
            "<form action=\"/x\"><form action='/y'><input name=z></form></form>", "<form action=\"/open\">",
            "<input name=\"orphan\">", "</form>", "\u0130", "text", "\n", "<", ">", '"', "'", "href=", "é"]
    return "".join(rnd.choice(bits) for _ in range(rnd.randint(1, 40)))


@needs_rust
@pytest.mark.parametrize("seed", range(4))
def test_html_extraction_matches_python(seed):
    rnd = random.Random(seed)
    for _ in range(1_000):
        html = _random_html(rnd)
        with python_only():
            want = (crawler.extract_hrefs(html), crawler._extract_forms(html, "https://lab.test/a/b"))
        got = (crawler.extract_hrefs(html), crawler._extract_forms(html, "https://lab.test/a/b"))
        assert got == want, html


# ---------------------------------------------------------------------------
# Fallbacks (run with or without the extension)
# ---------------------------------------------------------------------------

def test_python_fallback_runs_when_rust_is_switched_off():
    with python_only():
        assert fast.load() is None
        scope = guard.Scope.from_patterns(["*.example.com"], ["admin.example.com"])
        assert guard._check_fast(scope, "https://a.example.com/") is None
        assert scope.check("https://a.example.com/") == (True, "in scope (rule: *.example.com)")
        assert scope.check("https://admin.example.com/")[0] is False
        hits, paths = js_analyzer.raw_matches('apiKey: "AbCdEfGhIjKlMnOpQrStUvWx"; fetch(\'/api/x\')')
        assert ("api_key", "AbCdEfGhIjKlMnOpQrStUvWx", "high") in hits and paths == ["/api/x"]
        forms = crawler._extract_forms('<form action="/l"><input name="u"></form>', "https://lab.test/")
        assert forms == [{"action": "https://lab.test/l", "inputs": ["u"]}]


def test_rust_pattern_translation_refuses_what_could_differ():
    assert fast.rust_pattern(r"a\.b", re.I) == r"(?i)a\.b"
    assert fast.rust_pattern(r"x[\s]y").startswith("x[\\x{9}-\\x{D}")
    for bad in [r"(?=a)b", r"(a)\1", r"\w+", r"\bword", r"a\Z", r"[[]", r"[]a]", "[a"]:
        with pytest.raises(ValueError):
            fast.rust_pattern(bad)
    with pytest.raises(ValueError):
        fast.rust_pattern("a", re.M)

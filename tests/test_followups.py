"""Follow-ups to the Rust ports: shared HTTP clients, AI triage off the event loop, the bounded
JS endpoint regex, several hosts per port scan, live request logging and banner parsing.
Nothing here leaves 127.0.0.1."""
from __future__ import annotations

import asyncio
import sys
import threading
import time

import httpx
import pytest

from mewtwo import guard
from mewtwo.modules.recon import js_analyzer, ports


# ---------------------------------------------------------------------------
# JS endpoint regex
# ---------------------------------------------------------------------------

def test_hostile_js_no_longer_stalls_the_python_scan(monkeypatch):
    monkeypatch.setenv("MEWTWO_NO_RUST", "1")   # the Python code path, with or without the extension
    hostile = 'fetch(a,"x")' * 8_700            # ~104 KB of calls and no semicolon
    start = time.perf_counter()
    hits, paths = js_analyzer.raw_matches(hostile)
    assert time.perf_counter() - start < 1.0    # was about 4.5 s with the unbounded [^;]*
    assert paths == []


@pytest.mark.parametrize("js, want", [
    ('fetch("/api/orders")', ["/api/orders"]),
    ("import x from '/static/app.js';", ["/static/app.js"]),
    ("require('/lib/util')", ["/lib/util"]),
    ('fetch(url + "/a", {method: "POST"}); x = "/b"', ["/a"]),
    ("fetch(" + "a" * 250 + "'/too/far')", []),   # more than 200 characters after the call
])
def test_js_endpoints_still_found(monkeypatch, js, want):
    monkeypatch.setenv("MEWTWO_NO_RUST", "1")
    assert js_analyzer.raw_matches(js)[1] == want


# ---------------------------------------------------------------------------
# One HTTP client per step
# ---------------------------------------------------------------------------

def test_shared_client_reuses_a_client_it_is_given():
    async def go():
        marker = object()
        async with guard.shared_client(marker) as c:
            return c is marker

    assert asyncio.run(go())


def test_js_page_scan_uses_one_client_for_the_page_and_its_scripts(monkeypatch):
    opened = []
    pages = {
        "http://lab.test/": '<script src="/a.js"></script><script src="/b.js"></script>',
        "http://lab.test/a.js": 'var k = {apiKey: "AbCdEfGhIjKlMnOpQrStUvWx"};',
        "http://lab.test/b.js": 'fetch("/api/items")',
    }

    def fake_client(**kwargs):
        opened.append(kwargs)
        return httpx.AsyncClient(transport=httpx.MockTransport(
            lambda req: httpx.Response(200, text=pages.get(str(req.url), ""))))

    monkeypatch.setattr(guard, "client", fake_client)
    found = asyncio.run(js_analyzer.analyze_page_js("t", "http://lab.test/"))
    assert len(opened) == 1
    assert {(s.secret_type, s.value) for s in found} >= {
        ("api_key", "AbCdEfGhIjKlMnOpQrStUvWx"), ("endpoint", "/api/items")}


def test_crawl_uses_one_client(monkeypatch):
    from mewtwo.modules.recon import crawler

    opened = []
    site = {"http://127.0.0.1/": '<a href="/a">a</a><a href="/b">b</a>',
            "http://127.0.0.1/a": '<a href="/b">b</a>', "http://127.0.0.1/b": "end"}

    def fake_client(**kwargs):
        opened.append(kwargs)
        return httpx.AsyncClient(transport=httpx.MockTransport(
            lambda req: httpx.Response(200, text=site.get(str(req.url), ""))))

    class AllowAll:
        scope = guard.Scope.from_patterns(["127.0.0.1"])

    monkeypatch.setattr(guard, "client", fake_client)
    monkeypatch.setattr(guard, "policy", lambda: AllowAll)
    urls = asyncio.run(crawler.crawl("t", "http://127.0.0.1/", depth=2))
    assert sorted(u.url for u in urls) == sorted(site)
    assert len(opened) == 1


# ---------------------------------------------------------------------------
# AI triage runs off the event loop
# ---------------------------------------------------------------------------

def test_triage_runs_in_a_worker_thread_so_the_loop_keeps_going():
    from mewtwo.modules.hunt.checks.cors import CORSCheck

    loop_thread = threading.get_ident()
    seen = {}

    class SlowAI:
        def triage_finding(self, check_name, vector_url, evidence, db_path=None):
            seen["thread"] = threading.get_ident()
            time.sleep(0.3)     # a slow API call
            return {"is_finding": True, "severity": "low"}

    class Vector:
        url = "http://127.0.0.1/api"

    async def go():
        ticks = 0

        async def ticker():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.01)
                ticks += 1

        client = httpx.AsyncClient(transport=httpx.MockTransport(
            lambda req: httpx.Response(200, headers={"access-control-allow-origin": "*"})))
        t = asyncio.create_task(ticker())
        found = await CORSCheck().run(Vector(), client, ai=SlowAI())
        t.cancel()
        return found, ticks

    found, ticks = asyncio.run(go())
    assert found
    assert seen["thread"] != loop_thread
    assert ticks > 10, "the event loop was blocked while the AI call ran"


# ---------------------------------------------------------------------------
# Port scans: several hosts, shared rate, live logging, banners
# ---------------------------------------------------------------------------

def test_several_hosts_share_the_rate_limit(monkeypatch):
    calls = []

    async def fake_scan(exe, target_id, host, top_ports, port_list, rate=None):
        calls.append((host, rate))
        await asyncio.sleep(0.05)
        return []

    class Pol:
        rate = 8.0

    monkeypatch.setattr(ports, "scanner_path", lambda: "/fake/mewtwo-portscan")
    monkeypatch.setattr(ports, "_scan_with_mewtwo_scanner", fake_scan)
    monkeypatch.setattr(guard, "policy", lambda: Pol)
    start = time.perf_counter()
    result = asyncio.run(ports.scan_many("t", ["a.lab.test", "b.lab.test", "c.lab.test"]))
    assert set(result) == {"a.lab.test", "b.lab.test", "c.lab.test"}
    assert sorted(calls) == [(h, pytest.approx(8.0 / 3)) for h in ("a.lab.test", "b.lab.test", "c.lab.test")]
    assert time.perf_counter() - start < 0.14, "hosts were scanned one after another"


def test_scanner_lines_are_handled_as_they_arrive():
    script = "import sys, time\nfor i in range(3):\n    print(i, flush=True)\n    time.sleep(0.2)\n"
    arrivals = []

    async def go():
        start = time.perf_counter()
        rc, err = await ports._stream([sys.executable, "-c", script],
                                      lambda line: arrivals.append((line, time.perf_counter() - start)),
                                      timeout=10)
        return rc

    assert asyncio.run(go()) == 0
    assert [a[0] for a in arrivals] == ["0", "1", "2"]
    assert arrivals[0][1] < 0.3, "the first line waited for the process to finish"


@pytest.mark.parametrize("port, banner, want", [
    (22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", ("ssh", "OpenSSH_9.6p1")),
    (2222, "SSH-2.0-dropbear_2022.83", ("ssh", "dropbear_2022.83")),
    (25, "220 mail.lab.test ESMTP Postfix", ("smtp", "mail.lab.test ESMTP Postfix")),
    (21, "220 (vsFTPd 3.0.5) FTP ready", ("ftp", "(vsFTPd 3.0.5) FTP ready")),
    (5900, "RFB 003.008", ("vnc", "003.008")),
])
def test_service_and_version_come_from_the_greeting(port, banner, want):
    assert ports._service_name(port, banner) == want


def test_without_a_greeting_the_usual_port_name_is_used():
    service, version = ports._service_name(443, "")
    assert version == "" and service in ("https", "")   # "" where the OS has no services list


# ---------------------------------------------------------------------------
# Windows without Developer Mode: no symlinks
# ---------------------------------------------------------------------------

def test_active_workspace_works_where_symlinks_are_not_allowed(cli, monkeypatch):
    from pathlib import Path

    from mewtwo import config

    def no_symlinks(self, target, target_is_directory=False):
        raise OSError("A required privilege is not held by the client")   # what Windows says

    monkeypatch.setattr(Path, "symlink_to", no_symlinks)
    assert cli("init", "Local Lab", "--domain", "lab.test").exit_code == 0
    link = config.current_symlink()
    assert link.is_file() and not link.is_symlink()
    assert config.active_workspace() == config.workspace_path("local-lab").resolve()
    # Switching again replaces the file.
    assert cli("scope", "add", "127.0.0.1", "--type", "in").exit_code == 0

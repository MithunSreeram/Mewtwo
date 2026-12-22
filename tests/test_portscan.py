"""The Rust port scanner (mewtwo-portscan) as Mewtwo uses it: scope first, rate limit, request log.

Only ports on 127.0.0.1 that these tests open themselves are scanned. Tests that need the
binary are skipped when it isn't built; the fallback tests always run.
"""
from __future__ import annotations

import asyncio
import json
import socket
import threading

import pytest

from mewtwo import config
from mewtwo.modules.recon import ports

needs_scanner = pytest.mark.skipif(ports.scanner_path() is None,
                                   reason="mewtwo-portscan is not built (cargo build -p mewtwo-portscan)")


@pytest.fixture
def listener():
    """A local TCP server that greets like an SSH server, plus a port nothing listens on."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            with conn:
                conn.sendall(b"SSH-2.0-MewtwoLab\r\n")

    threading.Thread(target=serve, daemon=True).start()
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed = probe.getsockname()[1]
    probe.close()
    yield srv.getsockname()[1], closed
    stop.set()
    srv.close()


def _log_lines():
    path = config.require_active_workspace() / "requests.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def _lab_workspace(cli):
    cli("init", "Local Lab", "--domain", "lab.test")
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "50")


@needs_scanner
def test_rust_scanner_finds_the_open_port_and_logs_every_attempt(cli, listener):
    open_port, closed_port = listener
    _lab_workspace(cli)
    r = cli("recon", "ports", "127.0.0.1", "--ports", f"{open_port},{closed_port}")
    assert r.exit_code == 0, r.output
    assert str(open_port) in r.output and "1 open ports saved" in r.output

    sent = {e["url"]: e for e in _log_lines() if e["action"] == "sent" and e["method"] == "TCP"}
    assert sent[f"tcp://127.0.0.1:{open_port}"]["status"] == "open"
    assert sent[f"tcp://127.0.0.1:{closed_port}"]["status"] == "closed"


@needs_scanner
def test_rust_scanner_keeps_off_ports_the_scope_blocks(cli, listener):
    open_port, closed_port = listener
    _lab_workspace(cli)
    cli("scope", "add", f"127.0.0.1:{open_port}", "--type", "out")
    r = cli("recon", "ports", "127.0.0.1", "--ports", f"{open_port},{closed_port}")
    assert r.exit_code == 0, r.output
    log = _log_lines()
    assert any(e["action"] == "blocked" and e["url"] == f"tcp://127.0.0.1:{open_port}" for e in log)
    assert not any(e["action"] == "sent" and e["url"] == f"tcp://127.0.0.1:{open_port}" for e in log)
    assert any(e["action"] == "sent" and e["url"] == f"tcp://127.0.0.1:{closed_port}" for e in log)


@needs_scanner
def test_rust_scanner_expands_the_common_port_list(cli, mewtwo_home):
    rc_out = asyncio.run(ports.run(ports.scanner_path(), "--expand", "--ports", "top100"))
    assert rc_out[0] == 0
    listed = [int(p) for p in rc_out[1].strip().split(",")]
    assert len(listed) == 100 and 22 in listed and 443 in listed


def test_without_the_scanner_or_nmap_the_scan_is_skipped(monkeypatch, cli):
    _lab_workspace(cli)
    monkeypatch.setenv("MEWTWO_PORTSCANNER", "nmap")   # never pick the Rust scanner
    monkeypatch.setattr(ports, "tool_available", lambda name: False)
    assert ports.scanner_path() is None
    assert asyncio.run(ports.scan_ports("t", "127.0.0.1", ports=[22])) == []


def test_nmap_is_used_when_the_scanner_is_missing(monkeypatch, cli):
    _lab_workspace(cli)
    monkeypatch.setenv("MEWTWO_PORTSCAN_BIN", "/nonexistent/mewtwo-portscan")
    monkeypatch.setattr(ports, "tool_available", lambda name: name == "nmap")
    calls = []

    async def fake_run(*cmd, timeout=300, check=False):
        calls.append(cmd)
        xml = ('<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/>'
               '<service name="ssh" product="OpenSSH" version="9.6"/></port></ports></host></nmaprun>')
        return 0, xml, ""

    monkeypatch.setattr(ports, "run", fake_run)
    found = asyncio.run(ports.scan_ports("t", "127.0.0.1", ports=[22]))
    assert calls and calls[0][0] == "nmap" and "-p22" in calls[0]
    assert [(p.port, p.service, p.version) for p in found] == [(22, "ssh", "OpenSSH 9.6")]


def test_scanner_output_is_parsed_and_logged(cli):
    _lab_workspace(cli)
    from mewtwo import guard

    pol = guard.policy()
    out = "\n".join([
        json.dumps({"host": "127.0.0.1", "ip": "127.0.0.1", "port": 22, "state": "open",
                    "banner": "SSH-2.0-x", "elapsed_ms": 1}),
        json.dumps({"host": "127.0.0.1", "ip": "127.0.0.1", "port": 23, "state": "closed",
                    "banner": "", "elapsed_ms": 1}),
        "not json",
    ])
    found = ports._parse_scanner_lines("t", "127.0.0.1", out, pol)
    assert [(p.port, p.banner) for p in found] == [(22, "SSH-2.0-x")]
    states = {e["url"]: e["status"] for e in _log_lines() if e.get("method") == "TCP"}
    assert states == {"tcp://127.0.0.1:22": "open", "tcp://127.0.0.1:23": "closed"}

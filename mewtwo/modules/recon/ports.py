"""Port discovery.

Mewtwo's own scanner, ``mewtwo-portscan`` (a small Rust program in ``rust/portscan``), is used
when it is installed: it keeps to the program's rate limit, and every connection attempt is
written to ``requests.jsonl`` like any HTTP request. Without it, Mewtwo falls back to nmap
(``-sV`` service detection, but nmap's traffic skips the rate limit and the request log).

``MEWTWO_PORTSCANNER=nmap`` forces nmap; ``MEWTWO_PORTSCAN_BIN`` points at a scanner binary that
is not on PATH. A scanner next to the running Python (in the venv's bin or Scripts folder) is
found too.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import socket
import sys
import uuid
import xml.etree.ElementTree as ET

from ... import guard
from ...models.recon import Port
from ...utils.console import info, warn
from ...utils.process import run, tool_available

SCANNER = "mewtwo-portscan"
# Windows retries a refused connection for about two seconds before it reports "refused", so a
# shorter timeout there would show closed ports as filtered.
CONNECT_TIMEOUT_MS = 2500 if sys.platform == "win32" else 1500
BANNER_MS = 500
MAX_PARALLEL_HOSTS = 4


async def scan_ports(
    target_id: str,
    host: str,
    top_ports: int = 1000,
    ports: list[int] | None = None,
) -> list[Port]:
    """Find open TCP ports on host, return Port models.

    ``ports`` picks exact ports; otherwise ``top_ports`` picks how many common ports to try (the
    built-in scanner tries nmap's top 100 for up to 100, and nmap's top 1000 above that)."""
    exe = scanner_path()
    if exe:
        return await _scan_with_mewtwo_scanner(exe, target_id, host, top_ports, ports)
    if not tool_available("nmap"):
        warn("Neither mewtwo-portscan nor nmap was found, so the port scan was skipped. "
             "Build the scanner with: cargo install --path rust/portscan")
        return []
    return await _scan_with_nmap(target_id, host, top_ports, ports)


def scanner_path() -> str | None:
    """Where the Rust scanner is, or None to use nmap."""
    if os.environ.get("MEWTWO_PORTSCANNER", "").strip().lower() == "nmap":
        return None
    explicit = os.environ.get("MEWTWO_PORTSCAN_BIN", "").strip()
    if explicit:
        return explicit if os.path.isfile(explicit) and os.access(explicit, os.X_OK) else None
    found = shutil.which(SCANNER)
    if found:
        return found
    # Next to this Python, e.g. .venv/Scripts on Windows, where install-windows.ps1 puts it. That
    # folder is only on PATH while the venv is activated.
    beside = os.path.join(os.path.dirname(sys.executable), SCANNER + (".exe" if os.name == "nt" else ""))
    return beside if os.path.isfile(beside) and os.access(beside, os.X_OK) else None


async def scan_many(
    target_id: str, hosts: list[str], top_ports: int = 1000
) -> dict[str, list[Port]]:
    """Scan several in-scope hosts. With the Rust scanner, up to MAX_PARALLEL_HOSTS run side by
    side and split the program's rate limit between them, so the total stays within it. nmap
    runs one host at a time, as before (its traffic isn't rate-limited, so running it in
    parallel would only add load)."""
    if not hosts:
        return {}
    exe = scanner_path()
    if not exe:
        return {host: await scan_ports(target_id, host, top_ports) for host in hosts}
    parallel = min(MAX_PARALLEL_HOSTS, len(hosts))
    rate = _policy_rate() / parallel
    sem = asyncio.Semaphore(parallel)

    async def one(host: str) -> list[Port]:
        async with sem:
            return await _scan_with_mewtwo_scanner(exe, target_id, host, top_ports, None, rate=rate)

    results = await asyncio.gather(*(one(h) for h in hosts))
    return dict(zip(hosts, results))


def _policy_rate() -> float:
    pol = guard.policy()
    rate = pol.rate if pol.rate and pol.rate > 0 else guard.DEFAULT_RATE
    return min(rate, 10_000.0)


# Greetings that say what is listening. The scanner only waits for these; it never sends a probe.
_BANNERS = [
    (re.compile(r"SSH-[\d.]+-(\S+)"), "ssh"),
    (re.compile(r"220[ -](?=.*\b(?:ESMTP|SMTP|Postfix|Exim|Sendmail)\b)(.*)", re.I), "smtp"),
    (re.compile(r"220[ -](?=.*\bFTP\b)(.*)", re.I), "ftp"),
    (re.compile(r"\+OK (.*)"), "pop3"),
    (re.compile(r"\* OK (.*)"), "imap"),
    (re.compile(r"RFB (\d{3}\.\d{3})"), "vnc"),
]


def _service_name(port: int, banner: str = "") -> tuple[str, str]:
    """(service, version) from the greeting when it names one, else the usual name for the port."""
    for pattern, service in _BANNERS:
        m = pattern.match(banner)
        if m:
            return service, m.group(1).strip()[:100]
    try:
        return socket.getservbyport(port, "tcp"), ""
    except (OSError, OverflowError):
        return "", ""


async def _scan_with_mewtwo_scanner(
    exe: str, target_id: str, host: str, top_ports: int, ports: list[int] | None,
    rate: float | None = None,
) -> list[Port]:
    pol = guard.policy()
    if ports is None:
        spec = "top100" if top_ports <= 100 else "top1000"
        rc, out, err = await run(exe, "--expand", "--ports", spec, timeout=30)
        if rc != 0:
            warn(f"mewtwo-portscan could not list ports: {err.strip()}")
            return []
        ports = [int(p) for p in out.strip().split(",") if p.strip()]

    # The caller already checked the host. Each port is checked too, so an out-of-scope rule with
    # a port (``app.example.com:8080``) keeps the scanner off that port.
    allowed: list[int] = []
    for port in sorted(set(ports)):
        url = f"tcp://{host}:{port}"
        for scheme in ("http", "https"):
            ok, reason = pol.scope.check(f"{scheme}://{host}:{port}/")
            if not ok:
                pol.log(action="blocked", method="TCP", url=url, reason=reason)
                break
        else:
            allowed.append(port)
    if not allowed:
        warn(f"No port on {host} is in scope, so nothing was scanned.")
        return []
    if pol.dry_run:
        for port in allowed:
            pol.log(action="dry-run", method="TCP", url=f"tcp://{host}:{port}", passive=False)
        info(f"[dry-run] would scan {len(allowed)} ports on {host}")
        return []

    rate = rate if rate else _policy_rate()
    per_port = max(1.0 / rate, (CONNECT_TIMEOUT_MS + BANNER_MS) / 1000 / 32)
    info(f"Port scanning {host}: {len(allowed)} ports at up to {rate:g} per second...")
    cmd = [
        exe,
        "--host", host,
        "--ports", ",".join(map(str, allowed)),
        "--rate", f"{rate:g}",
        "--timeout-ms", str(CONNECT_TIMEOUT_MS),
        "--banner", "--banner-ms", str(BANNER_MS),
        "--json",
    ]
    found: list[Port] = []

    def on_line(line: str) -> None:
        port = _handle_scanner_line(target_id, host, line, pol)
        if port is not None:
            found.append(port)

    try:
        rc, err = await _stream(cmd, on_line, timeout=len(allowed) * per_port + 60)
    except Exception as e:
        warn(f"mewtwo-portscan failed for {host}: {e}")
        return found
    if rc != 0:
        warn(f"mewtwo-portscan failed for {host}: {err.strip()}")
    return found


async def _stream(cmd: list[str], on_line, timeout: float) -> tuple[int, str]:
    """Run cmd and hand each stdout line to ``on_line`` as it arrives, so every connection
    attempt reaches requests.jsonl when it happens, not when the whole scan ends."""
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    assert proc.stdout and proc.stderr

    async def pump() -> None:
        async for raw in proc.stdout:
            on_line(raw.decode(errors="replace").rstrip("\r\n"))

    try:
        _, err = await asyncio.wait_for(asyncio.gather(pump(), proc.stderr.read()), timeout)
        await proc.wait()
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"port scan timed out after {timeout:.0f}s")
    return proc.returncode or 0, err.decode(errors="replace")


def _handle_scanner_line(target_id: str, host: str, line: str, pol: guard.Policy) -> Port | None:
    """Log one scanner line; return a Port if it reports an open one."""
    try:
        row = json.loads(line)
        port, state = int(row["port"]), str(row["state"])
    except (ValueError, KeyError, TypeError):
        return None
    pol.log(action="sent", method="TCP", url=f"tcp://{host}:{port}", status=state, passive=False)
    if state != "open":
        return None
    banner = str(row.get("banner", ""))[:256]
    service, version = _service_name(port, banner)
    return Port(
        id=str(uuid.uuid4()),
        target_id=target_id,
        host=host,
        port=port,
        protocol="tcp",
        service=service,
        version=version,
        banner=banner,
    )


def _parse_scanner_lines(target_id: str, host: str, output: str, pol: guard.Policy) -> list[Port]:
    found = [_handle_scanner_line(target_id, host, line, pol) for line in output.splitlines()]
    return [p for p in found if p is not None]


async def _scan_with_nmap(
    target_id: str, host: str, top_ports: int, ports: list[int] | None
) -> list[Port]:
    info(f"Port scanning {host} with nmap (top {top_ports})...")
    selection = [f"-p{','.join(map(str, ports))}"] if ports else [f"--top-ports={top_ports}"]
    try:
        _, stdout, _ = await run(
            "nmap",
            "-sV",
            *selection,
            "-oX", "-",   # XML output to stdout
            "--open",
            "-T4",
            host,
            timeout=300,
        )
        return _parse_nmap_xml(target_id, host, stdout)
    except Exception as e:
        warn(f"nmap scan failed for {host}: {e}")
        return []


def _parse_nmap_xml(target_id: str, host: str, xml_output: str) -> list[Port]:
    ports: list[Port] = []
    try:
        root = ET.fromstring(xml_output)
        for port_elem in root.findall(".//port"):
            state = port_elem.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port_elem.find("service")
            ports.append(Port(
                id=str(uuid.uuid4()),
                target_id=target_id,
                host=host,
                port=int(port_elem.get("portid", 0)),
                protocol=port_elem.get("protocol", "tcp"),
                service=service.get("name", "") if service is not None else "",
                version=(
                    f"{service.get('product', '')} {service.get('version', '')}".strip()
                    if service is not None else ""
                ),
                banner=service.get("extrainfo", "") if service is not None else "",
            ))
    except ET.ParseError:
        pass
    return ports

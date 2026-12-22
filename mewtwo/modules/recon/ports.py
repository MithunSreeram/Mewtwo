"""Port discovery.

Mewtwo's own scanner, ``mewtwo-portscan`` (a small Rust program in ``rust/portscan``), is used
when it is installed: it keeps to the program's rate limit, and every connection attempt is
written to ``requests.jsonl`` like any HTTP request. Without it, Mewtwo falls back to nmap
(``-sV`` service detection, but nmap's traffic skips the rate limit and the request log).

``MEWTWO_PORTSCANNER=nmap`` forces nmap; ``MEWTWO_PORTSCAN_BIN`` points at a scanner binary that
is not on PATH.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import uuid
import xml.etree.ElementTree as ET

from ... import guard
from ...models.recon import Port
from ...utils.console import info, warn
from ...utils.process import run, tool_available

SCANNER = "mewtwo-portscan"
CONNECT_TIMEOUT_MS = 1500
BANNER_MS = 500


async def scan_ports(
    target_id: str,
    host: str,
    top_ports: int = 1000,
    ports: list[int] | None = None,
) -> list[Port]:
    """Find open TCP ports on host, return Port models.

    ``ports`` picks exact ports; otherwise ``top_ports`` picks how many common ports to try (the
    built-in scanner tries nmap's top 100 for up to 100, and adds 1-1024 above that)."""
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
    return shutil.which(SCANNER)


def _service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, OverflowError):
        return ""


async def _scan_with_mewtwo_scanner(
    exe: str, target_id: str, host: str, top_ports: int, ports: list[int] | None
) -> list[Port]:
    pol = guard.policy()
    if ports is None:
        spec = "top100" if top_ports <= 100 else "top100,1-1024"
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

    rate = pol.rate if pol.rate and pol.rate > 0 else guard.DEFAULT_RATE
    rate = min(rate, 10_000.0)
    per_port = max(1.0 / rate, (CONNECT_TIMEOUT_MS + BANNER_MS) / 1000)
    info(f"Port scanning {host}: {len(allowed)} ports at up to {rate:g} per second...")
    try:
        rc, out, err = await run(
            exe,
            "--host", host,
            "--ports", ",".join(map(str, allowed)),
            "--rate", f"{rate:g}",
            "--timeout-ms", str(CONNECT_TIMEOUT_MS),
            "--banner", "--banner-ms", str(BANNER_MS),
            "--json",
            timeout=int(len(allowed) * per_port) + 60,
        )
    except Exception as e:
        warn(f"mewtwo-portscan failed for {host}: {e}")
        return []
    if rc != 0:
        warn(f"mewtwo-portscan failed for {host}: {err.strip()}")
        return []
    return _parse_scanner_lines(target_id, host, out, pol)


def _parse_scanner_lines(target_id: str, host: str, output: str, pol: guard.Policy) -> list[Port]:
    found: list[Port] = []
    for line in output.splitlines():
        try:
            row = json.loads(line)
            port, state = int(row["port"]), str(row["state"])
        except (ValueError, KeyError, TypeError):
            continue
        pol.log(action="sent", method="TCP", url=f"tcp://{host}:{port}", status=state, passive=False)
        if state == "open":
            found.append(Port(
                id=str(uuid.uuid4()),
                target_id=target_id,
                host=host,
                port=port,
                protocol="tcp",
                service=_service_name(port),
                banner=str(row.get("banner", ""))[:256],
            ))
    return found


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

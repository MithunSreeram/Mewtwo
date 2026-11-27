"""v0.3: the scope guard is the only way out, and it enforces scope, program rules and dry-run."""
import ast
import asyncio
import json
import time
from pathlib import Path

import httpx
import pytest

from mewtwo import guard
from mewtwo.guard import Policy, Rule, Scope

PKG = Path(__file__).resolve().parents[1] / "mewtwo"
# The only files allowed to build raw httpx clients. report/submit.py talks to platform APIs (removed in v1).
ALLOWED_RAW_CLIENTS = {"guard.py", "modules/report/submit.py"}


def test_no_module_bypasses_the_guard():
    offenders = []
    for path in PKG.rglob("*.py"):
        rel = path.relative_to(PKG).as_posix()
        if rel in ALLOWED_RAW_CLIENTS:
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "httpx":
                if node.attr in {"AsyncClient", "Client", "get", "post", "put", "delete", "patch", "request", "stream"}:
                    # type annotations like `client: httpx.AsyncClient` are fine; calls are not
                    offenders.append((rel, node.attr, node.lineno))
    calls = []
    for rel, attr, line in offenders:
        src = (PKG / rel).read_text().splitlines()[line - 1]
        if f"httpx.{attr}(" in src:
            calls.append(f"{rel}:{line}: {src.strip()}")
    assert not calls, "Modules must use mewtwo.guard.client()/passive_client():\n" + "\n".join(calls)


@pytest.mark.parametrize("pattern,url,ok", [
    ("example.com", "https://example.com/x", True),
    ("example.com", "https://api.example.com/x", False),
    ("*.example.com", "https://api.example.com/x", True),
    ("*.example.com", "https://example.com/x", False),
    ("example.com:8443", "https://example.com:8443/", True),
    ("example.com:8443", "https://example.com/", False),
    ("example.com/api/*", "https://example.com/api/users", True),
    ("example.com/api/*", "https://example.com/admin", False),
    ("https://example.com", "http://example.com/", False),
])
def test_rule_matching(pattern, url, ok):
    assert Rule.parse(pattern).matches(url) is ok


def test_out_of_scope_always_wins():
    s = Scope.from_patterns(["*.example.com"], ["admin.example.com"])
    assert s.allows("https://api.example.com/")
    assert not s.allows("https://admin.example.com/")


def test_no_in_scope_rules_means_nothing_allowed():
    assert not Scope.from_patterns([]).allows("https://example.com/")


def _get(pol, url, **kw):
    async def go():
        async with guard.client(pol=pol, **kw) as c:
            return await c.get(url)
    return asyncio.run(go())


def test_blocks_out_of_scope_and_logs(tmp_path, lab):
    pol = Policy(Scope.from_patterns(["example.test"]), log_path=tmp_path / "log.jsonl")
    with pytest.raises(guard.OutOfScopeError):
        _get(pol, f"http://{lab}/")
    entry = json.loads((tmp_path / "log.jsonl").read_text().splitlines()[-1])
    assert entry["action"] == "blocked"


def test_redirect_to_out_of_scope_is_blocked(tmp_path, lab):
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), log_path=tmp_path / "log.jsonl")
    with pytest.raises(guard.OutOfScopeError):
        _get(pol, f"http://{lab}/go?next=https://outside.example/")
    actions = [json.loads(l)["action"] for l in (tmp_path / "log.jsonl").read_text().splitlines()]
    assert actions == ["sent", "blocked"]


def test_adds_program_headers(lab):
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), headers={"X-Bug-Bounty": "ms"})
    r = _get(pol, f"http://{lab}/")
    assert r.request.headers["X-Bug-Bounty"] == "ms"


def test_rate_limit_spaces_requests(lab):
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), rate=10)

    async def go():
        async with guard.client(pol=pol) as c:
            for _ in range(4):
                await c.get(f"http://{lab}/")
    t = time.monotonic()
    asyncio.run(go())
    assert time.monotonic() - t >= 0.29  # 4 requests at 10/s need at least 3 gaps of 0.1 s


def test_dry_run_sends_nothing(tmp_path, lab):
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), dry_run=True, log_path=tmp_path / "log.jsonl")
    r = _get(pol, f"http://{lab}/search?q=x")
    assert r.status_code == 599
    assert json.loads((tmp_path / "log.jsonl").read_text())["action"] == "dry-run"


def test_passive_client_only_reaches_osint_hosts(tmp_path, lab):
    pol = Policy(Scope.from_patterns(["127.0.0.1"]))

    async def go():
        async with guard.passive_client(pol=pol) as c:
            return await c.get(f"http://{lab}/")
    with pytest.raises(guard.OutOfScopeError):
        asyncio.run(go())


def test_cli_dry_run_hunt_sends_nothing(cli, mewtwo_home, lab):
    cli("init", "Local Lab", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")
    assert cli("recon", "crawl", f"http://{lab}").exit_code == 0
    assert cli("surface", "map", "--no-ai").exit_code == 0
    r = cli("--dry-run", "hunt", "run", "--no-ai")
    assert r.exit_code == 0, r.output
    from mewtwo import config
    log = [json.loads(l) for l in (config.require_active_workspace() / "requests.jsonl").read_text().splitlines()]
    hunt_lines = log[[i for i, l in enumerate(log) if l["action"] == "dry-run"][0]:]
    assert hunt_lines and all(l["action"] in ("dry-run", "blocked") for l in hunt_lines)


def test_scope_check_command(cli, mewtwo_home):
    cli("init", "Acme", "--domain", "example.com")
    cli("scope", "add", "*.example.com", "--type", "in")
    cli("scope", "add", "admin.example.com", "--type", "out")
    assert cli("scope", "check", "https://api.example.com/").exit_code == 0
    r = cli("scope", "check", "https://admin.example.com/")
    assert r.exit_code == 1 and "out of scope" in r.output

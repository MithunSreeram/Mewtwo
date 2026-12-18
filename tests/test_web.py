"""Web dashboard (mewtwo serve): browser-facing hardening, and the scope guard path.

The dashboard never builds HTTP clients of its own (test_guard.test_no_module_bypasses_the_guard
also scans mewtwo/web). These tests check that jobs started from the dashboard really go through
the guard: scope (including rules edited in the UI), program headers, dry-run, and the policy of
the workspace that is active when the job starts.
"""
from __future__ import annotations

import json
import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from mewtwo import config, guard  # noqa: E402
from mewtwo.web.app import create_app  # noqa: E402

W = {"X-Mewtwo": "1", "origin": "http://testserver"}  # what the dashboard tab sends on state-changing requests


@pytest.fixture(autouse=True)
def _reset_guard():
    guard.configure(dry_run=False, policy=None)
    yield
    guard.configure(dry_run=False, policy=None)


@pytest.fixture
def client(mewtwo_home):
    with TestClient(create_app()) as c:
        yield c


def _wait(c: TestClient, timeout: float = 60.0) -> dict:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        st = c.get("/api/jobs").json()
        if st["status"] != "running":
            return st
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def _log(lines_from: int = 0) -> list[dict]:
    p = config.active_workspace() / "requests.jsonl"
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines()][lines_from:]


@pytest.fixture
def lab_ws(cli, lab):
    """A workspace on the lab with in-scope rules, a program header and recon + surface done."""
    cli("init", "Local Lab", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500", "--header", "X-Bug-Bounty: ms")
    assert cli("recon", "crawl", f"http://{lab}").exit_code == 0
    guard.configure(policy=None)
    return lab


@pytest.fixture
def seen(monkeypatch):
    """Record every request that reaches the guard's transport (after it adds program headers)."""
    requests = []
    original = guard.GuardTransport.handle_async_request

    async def spy(self, request):
        try:
            return await original(self, request)
        finally:
            requests.append((str(request.url), dict(request.headers)))

    monkeypatch.setattr(guard.GuardTransport, "handle_async_request", spy)
    return requests


# --------------------------------------------------------------------------- hardening

def test_allowlisted_host_ok(client):
    assert client.get("/api/health").status_code == 200


def test_rebinding_host_rejected(client):
    # A DNS-rebinding page's request arrives with Host: evil.com and is rejected by TrustedHost.
    assert client.get("/api/health", headers={"host": "evil.com"}).status_code == 400


def test_localhost_host_ok(mewtwo_home):
    c = TestClient(create_app(allowed_hosts=["localhost", "127.0.0.1", "testserver"]))
    assert c.get("/api/health", headers={"host": "localhost:8000"}).status_code == 200
    assert c.get("/api/health", headers={"host": "127.0.0.1:8000"}).status_code == 200


def test_loopback_guard_blocks_non_loopback_client(mewtwo_home):
    # TestClient's peer is "testclient" (not loopback), so the guard must reject it when enabled.
    c = TestClient(create_app(allowed_hosts=["testserver"], loopback_only=True))
    assert c.get("/api/health").status_code == 403


def test_security_headers(client):
    h = client.get("/api/health").headers
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-frame-options"] == "DENY"
    assert h["x-content-type-options"] == "nosniff"


def test_state_change_without_dashboard_header_is_rejected(client):
    # A plain cross-site form POST can't add a custom header, so CSRF is refused.
    r = client.post("/api/workspaces", json={"name": "Acme"})
    assert r.status_code == 403
    assert not config.workspace_path("acme").exists()


def test_state_change_without_origin_is_rejected(client):
    # Browsers always send Origin on a page's POST, so a change with none didn't come from the dashboard tab.
    r = client.post("/api/workspaces", json={"name": "Acme"}, headers={"X-Mewtwo": "1"})
    assert r.status_code == 403
    assert not config.workspace_path("acme").exists()


def test_csp_limits_live_connections_to_the_dashboard(client):
    csp = client.get("/api/health").headers["content-security-policy"]
    connect = next(p for p in csp.split(";") if "connect-src" in p).split()
    assert connect == ["connect-src", "'self'", "ws://testserver", "wss://testserver"]


@pytest.fixture
def locked(mewtwo_home):
    with TestClient(create_app(token="per-launch-secret")) as c:
        yield c


def test_api_needs_the_launch_token(locked):
    assert locked.get("/api/health").status_code == 401
    assert locked.get("/api/health", headers={"X-Mewtwo-Token": "wrong"}).status_code == 401
    assert locked.get("/api/health", headers={"X-Mewtwo-Token": "per-launch-secret"}).status_code == 200
    r = locked.post("/api/workspaces", json={"name": "Acme"}, headers=W)  # right Origin, no token
    assert r.status_code == 401 and not config.workspace_path("acme").exists()
    r = locked.post("/api/workspaces", json={"name": "Acme"}, headers={**W, "X-Mewtwo-Token": "per-launch-secret"})
    assert r.status_code == 200


def test_page_itself_loads_without_the_token(locked):
    # The page and its static files hold no data; the page reads the token from its URL fragment.
    assert locked.get("/").status_code == 200
    assert locked.get("/static/app.js").status_code == 200


def test_live_log_needs_the_launch_token(locked):
    origin = {"origin": "http://127.0.0.1:8000"}
    for path in ("/ws", "/ws?token=wrong"):
        with pytest.raises(WebSocketDisconnect):
            with locked.websocket_connect(path, headers=origin) as ws:
                ws.receive_json()
    with locked.websocket_connect("/ws?token=per-launch-secret", headers=origin) as ws:
        assert ws.receive_json()["type"] == "state"


def test_cross_site_origin_is_rejected(client):
    r = client.post("/api/workspaces", json={"name": "Acme"}, headers={**W, "origin": "https://evil.example"})
    assert r.status_code == 403
    r = client.post("/api/workspaces", json={"name": "Acme"}, headers={**W, "origin": "http://localhost:8000"})
    assert r.status_code == 200


def test_websocket_from_another_site_is_refused(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"origin": "https://evil.example"}) as ws:
            ws.receive_json()
    with client.websocket_connect("/ws", headers={"origin": "http://127.0.0.1:8000"}) as ws:
        assert ws.receive_json()["type"] == "state"


def test_activate_rejects_path_tricks(client):
    client.post("/api/workspaces", json={"name": "Acme"}, headers=W)
    r = client.post("/api/workspaces/..%2F..%2Fetc/activate", headers=W)
    assert r.status_code in (400, 404)
    assert config.active_workspace().name == "acme"


def test_program_url_only_http(client):
    body = {"name": "Acme", "program_url": "javascript:alert(1)"}
    client.post("/api/workspaces", json=body, headers=W)
    assert client.get("/api/status").json()["target"]["program_url"] == ""


# --------------------------------------------------------------------------- scope guard path

def test_hunt_from_dashboard_goes_through_the_guard(client, lab_ws, seen):
    assert client.post("/api/jobs/surface", headers=W).status_code == 200
    assert _wait(client)["status"] == "idle"
    start = len(_log())

    assert client.post("/api/jobs/hunt", json={}, headers=W).status_code == 200
    st = _wait(client)
    assert st["status"] == "idle", st
    assert st["summary"]["findings"] > 0

    log = _log(start)
    assert log and all(e["action"] == "sent" for e in log)
    assert all(e["url"].startswith(f"http://{lab_ws}/") for e in log)
    # every request passed the guard's transport, and the program header was added to each one
    assert len(seen) >= len(log)
    assert all(h.get("x-bug-bounty") == "ms" for _, h in seen)
    titles = [f["title"] for f in client.get("/api/findings").json()]
    assert any("XSS" in t for t in titles)


def test_scope_rule_added_in_dashboard_is_enforced(client, lab_ws):
    r = client.post("/api/scope", json={"pattern": "127.0.0.1/go*", "scope_type": "out"}, headers=W)
    assert r.status_code == 200
    client.post("/api/jobs/surface", headers=W)
    _wait(client)
    start = len(_log())
    client.post("/api/jobs/hunt", json={}, headers=W)
    assert _wait(client)["status"] == "idle"

    log = _log(start)
    go = [e for e in log if "/go" in e["url"]]
    assert go and all(e["action"] == "blocked" for e in go)
    assert not any("Open Redirect" in f["title"] for f in client.get("/api/findings").json())
    assert "127.0.0.1/go*" in client.get("/api/program").json()["out_of_scope"]


def test_dry_run_hunt_from_dashboard_sends_nothing(client, lab_ws):
    client.post("/api/jobs/surface", headers=W)
    _wait(client)
    guard.configure(dry_run=True)   # what `mewtwo --dry-run serve` does
    assert client.get("/api/health").json()["dry_run"] is True
    start = len(_log())
    client.post("/api/jobs/hunt", json={}, headers=W)
    assert _wait(client)["status"] == "idle"
    log = _log(start)
    assert log and all(e["action"] in ("dry-run", "blocked") for e in log)
    assert client.get("/api/findings").json() == []


def test_jobs_need_in_scope_rules(client):
    client.post("/api/workspaces", json={"name": "Empty", "domain": "example.test"}, headers=W)
    r = client.post("/api/jobs/hunt", json={}, headers=W)
    assert r.status_code == 400 and "in-scope" in r.json()["detail"]
    r = client.post("/api/jobs/recon", json={}, headers=W)
    assert r.status_code == 400 and "in-scope" in r.json()["detail"]


def test_recon_needs_a_root_domain(client):
    client.post("/api/workspaces", json={"name": "No Domain"}, headers=W)
    client.post("/api/scope", json={"pattern": "example.test", "scope_type": "in"}, headers=W)
    r = client.post("/api/jobs/recon", json={}, headers=W)
    assert r.status_code == 400 and "root domain" in r.json()["detail"]


def test_switching_workspace_reloads_the_guard_policy(client, lab_ws):
    assert guard.policy().scope.allows(f"http://{lab_ws}/")   # caches the lab workspace's policy
    client.post("/api/workspaces", json={"name": "Other", "domain": "other.test"}, headers=W)
    assert config.active_workspace().name == "other"
    assert not guard.policy().scope.allows(f"http://{lab_ws}/")   # no stale scope from the lab


def test_no_workspace_switch_while_a_job_runs(client, lab_ws):
    hub = client.app.state.hub
    hub.state = {"status": "running", "job": "hunt", "detail": "", "summary": None}
    try:
        assert client.post("/api/workspaces", json={"name": "Other"}, headers=W).status_code == 409
        assert client.post("/api/workspaces/local-lab/activate", headers=W).status_code == 409
        assert client.post("/api/jobs/hunt", json={}, headers=W).status_code == 409
    finally:
        hub.state = {"status": "idle", "job": None, "detail": "", "summary": None}


def test_requests_log_endpoint(client, lab_ws):
    entries = client.get("/api/requests?last=5").json()
    assert 0 < len(entries) <= 5
    assert {"ts", "action", "url"} <= set(entries[0])


def test_job_output_streams_to_websocket(client, lab_ws):
    with client.websocket_connect("/ws") as ws:
        assert ws.receive_json()["type"] == "state"
        client.post("/api/jobs/surface", headers=W)
        events = []
        while not events or events[-1]["type"] not in ("job_done", "job_error"):
            events.append(ws.receive_json())
    assert events[-1]["type"] == "job_done"
    assert any(e["type"] == "log" and "attack vector" in e["line"] for e in events)

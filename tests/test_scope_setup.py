"""Setting up a workspace from the dashboard: scope rules, program rules, and scope import.

Everything the guide used to send to the terminal (scope add/check, program set) has a dashboard
endpoint that writes through the same validation and the same tables the guard reads.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from mewtwo import config, guard  # noqa: E402
from mewtwo import scope_import as si
from mewtwo.web.app import create_app  # noqa: E402

W = {"X-Mewtwo": "1", "origin": "http://testserver"}
FIX = Path(__file__).parent / "fixtures" / "scope"


@pytest.fixture(autouse=True)
def _reset_guard():
    guard.configure(dry_run=False, policy=None)
    yield
    guard.configure(dry_run=False, policy=None)


@pytest.fixture
def c(mewtwo_home):
    with TestClient(create_app()) as client:
        client.post("/api/workspaces", json={"name": "Acme", "domain": "acme.test"}, headers=W)
        yield client


def _running(client, job="hunt"):
    client.app.state.hub.state = {"status": "running", "job": job, "detail": "", "summary": None}


def _idle(client):
    client.app.state.hub.state = {"status": "idle", "job": None, "detail": "", "summary": None}


# --------------------------------------------------------------------------- patterns


@pytest.mark.parametrize(
    "pattern,expected,kind",
    [
        ("Example.COM", "example.com", "domain"),
        ("*.example.com", "*.example.com", "wildcard"),
        ("https://example.com/", "https://example.com", "url"),
        ("example.com/api/*", "example.com/api/*", "url"),
        ("82.196.42.196/28", "82.196.42.192/28", "cidr"),
        ("2001:db8::/32", "2001:db8::/32", "cidr"),
        ("127.0.0.1/go*", "127.0.0.1/go*", "url"),
        ("[::1]:8443", "[::1]:8443", "ip"),
        ("www.example.*", "www.example.*", "wildcard"),
    ],
)
def test_valid_patterns(pattern, expected, kind):
    assert guard.validate_pattern(pattern) == {"pattern": expected, "kind": kind}


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        "*",
        "*.com",
        "*.co.uk",
        "exa mple.com",
        "ftp://example.com",
        "10.0.0.0/4",
        "example.com:99999",
        "example.com:abc",
        "ex?mple.com",
        "a..example.com",
        "1.0.0.0-200.0.0.0",
        "999.1.1.1",
    ],
)
def test_invalid_patterns(pattern):
    with pytest.raises(ValueError):
        guard.validate_pattern(pattern)


def test_cidr_rules_match_ips_only():
    s = guard.Scope.from_patterns(["10.0.0.0/24"], ["10.0.0.5"])
    assert s.allows("http://10.0.0.9/admin")
    assert not s.allows("http://10.0.0.5/")  # out of scope wins
    assert not s.allows("http://10.0.1.1/")
    assert not s.allows("http://ten.example.com/")  # no DNS guessing


# --------------------------------------------------------------------------- scope rules


def test_scope_add_validates_and_rejects_duplicates(c):
    r = c.post("/api/scope", json={"pattern": "*.com", "scope_type": "in"}, headers=W)
    assert r.status_code == 400 and "too broad" in r.json()["detail"]
    assert (
        c.post(
            "/api/scope", json={"pattern": "HTTPS://Acme.test/", "scope_type": "in"}, headers=W
        ).json()["added"]
        == "https://acme.test"
    )
    r = c.post("/api/scope", json={"pattern": "https://acme.test", "scope_type": "out"}, headers=W)
    assert r.status_code == 409


def test_bulk_paste_adds_good_lines_and_explains_the_rest(c):
    text = "acme.test\n*.acme.test, api.acme.test  # main API\n*.com\n\nacme.test\n203.0.113.0/24"
    r = c.post("/api/scope/bulk", json={"text": text, "scope_type": "in"}, headers=W).json()
    assert r["added"] == ["acme.test", "*.acme.test", "api.acme.test", "203.0.113.0/24"]
    reasons = {s["pattern"]: s["reason"] for s in r["skipped"]}
    assert "too broad" in reasons["*.com"] and reasons["acme.test"] == "already a rule"
    assert set(c.get("/api/program").json()["in_scope"]) == set(r["added"])


def test_edit_rule_and_url_tester(c):
    c.post("/api/scope/bulk", json={"text": "*.acme.test", "scope_type": "in"}, headers=W)
    c.post("/api/scope", json={"pattern": "admin.acme.test", "scope_type": "in"}, headers=W)
    assert (
        c.get("/api/scope/check", params={"url": "admin.acme.test/login"}).json()["allowed"] is True
    )
    rule = next(r for r in c.get("/api/scope").json() if r["pattern"] == "admin.acme.test")
    r = c.patch(
        f"/api/scope/{rule['id']}", json={"scope_type": "out", "notes": "internal"}, headers=W
    )
    assert r.status_code == 200 and r.json()["scope_type"] == "out_of_scope"
    chk = c.get("/api/scope/check", params={"url": "https://admin.acme.test/login"}).json()
    assert chk == {
        "url": "https://admin.acme.test/login",
        "allowed": False,
        "reason": "out of scope (rule: admin.acme.test)",
    }
    assert (
        c.get("/api/scope/check", params={"url": "https://www.acme.test/"}).json()["allowed"]
        is True
    )
    assert c.patch("/api/scope/nope", json={"notes": "x"}, headers=W).status_code == 404


def test_validate_endpoint_reports_kind_and_duplicates(c):
    c.post("/api/scope", json={"pattern": "acme.test", "scope_type": "in"}, headers=W)
    assert c.get("/api/scope/validate", params={"pattern": "acme.test"}).json()["duplicate"] == "in"
    v = c.get("/api/scope/validate", params={"pattern": "10.0.0.0/16"}).json()
    assert v["ok"] and v["kind"] == "cidr" and v["duplicate"] is None
    assert c.get("/api/scope/validate", params={"pattern": "*"}).json()["ok"] is False


def test_scope_can_only_narrow_while_a_job_runs(c):
    c.post("/api/scope", json={"pattern": "acme.test", "scope_type": "in"}, headers=W)
    c.post("/api/scope", json={"pattern": "old.acme.test", "scope_type": "out"}, headers=W)
    rule = c.get("/api/scope").json()[0]
    _running(c)
    try:
        assert (
            c.post(
                "/api/scope", json={"pattern": "*.acme.test", "scope_type": "in"}, headers=W
            ).status_code
            == 409
        )
        assert (
            c.post(
                "/api/scope/bulk", json={"text": "x.acme.test", "scope_type": "in"}, headers=W
            ).status_code
            == 409
        )
        assert (
            c.patch(f"/api/scope/{rule['id']}", json={"notes": "x"}, headers=W).status_code == 409
        )
        assert (
            c.delete("/api/scope", params={"pattern": "old.acme.test"}, headers=W).status_code
            == 409
        )
        assert c.put("/api/program", json={"rate": 50}, headers=W).status_code == 409
        # narrowing still works, and the running job's guard sees it at once
        assert (
            c.post(
                "/api/scope", json={"pattern": "pay.acme.test", "scope_type": "out"}, headers=W
            ).status_code
            == 200
        )
        assert not guard.policy().scope.allows("https://pay.acme.test/")
        assert c.delete("/api/scope", params={"pattern": "acme.test"}, headers=W).status_code == 200
    finally:
        _idle(c)


def test_new_endpoints_need_the_dashboard_header(c):
    for method, path, body in [
        ("post", "/api/scope/bulk", {"text": "a.acme.test"}),
        ("put", "/api/program", {"rate": 2}),
        ("patch", "/api/workspace", {"name": "x"}),
        ("post", "/api/import/preview", {"platform": "hackerone"}),
        ("post", "/api/import/apply", {"items": []}),
    ]:
        assert getattr(c, method)(path, json=body).status_code == 403
        assert (
            getattr(c, method)(
                path, json=body, headers={**W, "origin": "https://evil.test"}
            ).status_code
            == 403
        )


# --------------------------------------------------------------------------- program rules


def test_program_rules_from_the_dashboard_reach_the_guard(c):
    r = c.put(
        "/api/program",
        json={
            "rate": 3,
            "headers": [
                {"name": "X-Bug-Bounty", "value": "ms"},
                {"name": "Authorization", "value": "Bearer s3cret"},
            ],
            "excluded_vulns": ["Open Redirect", "Open Redirect", "Self-XSS"],
            "notes": "no scanners on api",
        },
        headers=W,
    )
    assert r.status_code == 200
    p = r.json()
    assert p["rate"] == 3 and p["excluded_vulns"] == ["Open Redirect", "Self-XSS"]
    items = {h["name"]: h for h in p["header_items"]}
    assert items["X-Bug-Bounty"]["value"] == "ms"
    assert items["Authorization"] == {"name": "Authorization", "value": "", "masked": True}
    assert "s3cret" not in json.dumps(c.get("/api/program").json())
    pol = guard.policy()
    assert pol.rate == 3 and pol.headers == {"X-Bug-Bounty": "ms", "Authorization": "Bearer s3cret"}

    # save again without retyping the secret: keep=True leaves the stored value
    c.put(
        "/api/program",
        json={"rate": None, "headers": [{"name": "Authorization", "keep": True}]},
        headers=W,
    )
    pol = guard.policy()
    assert pol.rate == guard.DEFAULT_RATE and pol.headers == {"Authorization": "Bearer s3cret"}


@pytest.mark.parametrize(
    "body,needle",
    [
        ({"rate": 0}, "rate limit"),
        ({"rate": 5000}, "rate limit"),
        ({"headers": [{"name": "Host", "value": "x"}]}, "HTTP client"),
        ({"headers": [{"name": "X Bad", "value": "x"}]}, "valid header name"),
        ({"headers": [{"name": "X-A", "value": "a\r\nInjected: 1"}]}, "line breaks"),
        ({"headers": [{"name": "X-A", "value": ""}]}, "value"),
        ({"headers": [{"name": "X-A", "value": "1"}, {"name": "x-a", "value": "2"}]}, "once"),
        ({"headers": [{"name": "Cookie", "keep": True}]}, "No stored value"),
    ],
)
def test_program_rules_are_validated(c, body, needle):
    r = c.put("/api/program", json=body, headers=W)
    assert r.status_code == 400 and needle in r.json()["detail"]


def test_cli_and_dashboard_write_the_same_program_row(c, cli):
    assert cli("program", "set", "--rate", "7", "--header", "X-Bug-Bounty: cli").exit_code == 0
    p = c.get("/api/program").json()
    assert p["rate_limit"] == 7 and p["header_items"][0]["value"] == "cli"
    assert cli("program", "set", "--header", "Host: x").exit_code != 0


def test_edit_workspace_details(c):
    r = c.patch(
        "/api/workspace",
        json={
            "name": "Acme Corp",
            "domain": "Acme.TEST",
            "platform": "hackerone",
            "program_url": "https://hackerone.com/acme",
        },
        headers=W,
    )
    assert r.status_code == 200 and r.json()["target"]["root_domain"] == "acme.test"
    assert (
        c.patch(
            "/api/workspace", json={"name": "A", "program_url": "javascript:alert(1)"}, headers=W
        ).status_code
        == 400
    )
    assert (
        c.patch(
            "/api/workspace", json={"name": "A", "domain": "*.acme.test"}, headers=W
        ).status_code
        == 400
    )
    assert config.active_workspace().name == "acme"  # the folder never moves


# --------------------------------------------------------------------------- import: parsers


def _by_id(items):
    return {(i.identifier, i.in_scope): i for i in items}


def test_hackerone_csv_follows_the_platforms_meaning():
    items = si.classify(
        si.parse_hackerone_csv((FIX / "hackerone_scope.csv").read_text()), "hackerone"
    )
    got = {(i.action, i.pattern) for i in items if i.action != "skip"}
    assert {
        ("in", "acme.test"),
        ("in", "*.acme.test"),
        ("in", "*.internal-acme.test"),
        ("in", "167.187.0.0/16"),
        ("in", "82.196.42.192/28"),
        ("in", "*.apps.acme.test"),
        ("in", "sandbox.acme-pay.test"),
        ("in", "http://legacy.acme-pay.test"),
    } <= got
    # eligible_for_submission=false is out of scope; schemes are dropped so every scheme is blocked
    assert {
        ("out", "enterprise.acme.test"),
        ("out", "*.pages.acme.test"),
        ("out", "jobs.acme.test"),
        ("out", "*.acme-partner.test"),
        ("out", "status.acme.test"),
    } <= got
    by = _by_id(items)
    assert by[("sandbox.acme-pay.test", True)].note.startswith("In scope, but not eligible")
    for ident in ("Acme Desktop", "Acme Server", "id635150066", "test.acme.android"):
        assert (
            by[(ident, True)].action == "skip" and "listed for reference" in by[(ident, True)].note
        )
    assert by[("Acme Third Party Applications - *.acme.test", True)].action == "skip"
    assert [i.note for i in items if i.identifier == "api.acme.test"].count("Listed twice.") == 1
    assert by[("status.acme.test", True)].action == "skip"  # listed in and out: out wins


def test_hackerone_api_pages_parse_like_the_csv():
    a = si.parse_hackerone_json(json.loads((FIX / "hackerone_scopes_page1.json").read_text()))
    b = si.parse_hackerone_json(json.loads((FIX / "hackerone_scopes_page2.json").read_text()))
    from_api = {(i.action, i.pattern) for i in si.classify(a + b, "hackerone")}
    from_csv = {
        (i.action, i.pattern)
        for i in si.classify(
            si.parse_hackerone_csv((FIX / "hackerone_scope.csv").read_text()), "hackerone"
        )
    }
    assert from_api == from_csv
    prog = si.hackerone_program(json.loads((FIX / "hackerone_program.json").read_text()))
    assert prog["handle"] == "acme" and prog["offers_bounties"] is True
    sug = si.policy_suggestions(prog["policy"])
    assert sug["rate"] == 5 and sug["headers"] == [
        {"name": "X-Bug-Bounty", "value": "", "hint": "<your username>"}
    ]


@pytest.mark.parametrize("fixture", ["bugcrowd_scope_jsonapi.json", "bugcrowd_scope_groups.json"])
def test_bugcrowd_shapes(fixture):
    items = si.classify(si.parse_bugcrowd_json(json.loads((FIX / fixture).read_text())), "bugcrowd")
    got = {(i.action, i.pattern) for i in items}
    assert ("in", "https://*.shop.test") in got and ("in", "https://api-prod.shop.test") in got
    assert ("out", "erwin.shop.test") in got
    android = [i for i in items if "play.google.com" in i.identifier]
    assert android and all(i.action == "skip" for i in android)  # a store link isn't a web target


def test_bugcrowd_network_targets_and_odd_values():
    items = si.classify(
        si.parse_bugcrowd_json(json.loads((FIX / "bugcrowd_scope_jsonapi.json").read_text())),
        "bugcrowd",
    )
    got = {(i.action, i.pattern) for i in items}
    assert {
        ("in", "203.0.113.0/24"),
        ("in", "198.51.100.7"),
        ("in", "bugcrowd-*your-own-instance*.cloud.chat.test"),
    } <= got
    star = next(i for i in items if i.identifier == "*")
    assert star.action == "skip" and "already blocks" in star.note
    assert next(i for i in items if i.identifier == "███").action == "skip"


def test_existing_rules_are_marked():
    items = si.classify(
        si.parse_hackerone_csv((FIX / "hackerone_scope.csv").read_text()),
        "hackerone",
        existing={"acme.test": "in"},
    )
    i = next(i for i in items if i.identifier == "acme.test")
    assert i.action == "skip" and i.existing == "in"


# --------------------------------------------------------------------------- import: endpoints


def test_import_paste_preview_then_apply(c):
    text = (FIX / "hackerone_scope.csv").read_text()
    prev = c.post(
        "/api/import/preview",
        json={"platform": "hackerone", "mode": "paste", "text": text},
        headers=W,
    )
    assert prev.status_code == 200
    body = prev.json()
    assert body["counts"]["in"] == 9 and body["counts"]["out"] == 5
    assert c.get("/api/scope").json() == []  # preview saves nothing
    chosen = [
        {"pattern": i["pattern"], "action": i["action"], "note": i["note"]}
        for i in body["items"]
        if i["action"] != "skip"
    ]
    r = c.post(
        "/api/import/apply",
        json={"platform": "hackerone", "program": "acme", "items": chosen},
        headers=W,
    ).json()
    assert len(r["added"]) == 14 and r["skipped"] == []
    chk = lambda u: c.get("/api/scope/check", params={"url": u}).json()["allowed"]  # noqa: E731
    assert chk("https://www.acme.test/") and chk("http://167.187.4.4/")
    assert not chk("https://blog.pages.acme.test/") and not chk("http://jobs.acme.test/")
    notes = {r["pattern"]: r["notes"] for r in c.get("/api/scope").json()}
    assert notes["acme.test"].startswith("HackerOne acme")
    # a second import of the same file adds nothing
    again = c.post(
        "/api/import/preview",
        json={"platform": "hackerone", "mode": "paste", "text": text},
        headers=W,
    ).json()
    assert again["counts"]["in"] == 0 and again["counts"]["out"] == 0


def test_import_apply_revalidates_and_respects_running_jobs(c):
    r = c.post(
        "/api/import/apply",
        json={
            "items": [
                {"pattern": "*", "action": "in"},
                {"pattern": "a.acme.test", "action": "skip"},
            ]
        },
        headers=W,
    ).json()
    assert r["added"] == [] and len(r["skipped"]) == 2
    _running(c)
    try:
        assert (
            c.post(
                "/api/import/apply",
                json={"items": [{"pattern": "a.acme.test", "action": "in"}]},
                headers=W,
            ).status_code
            == 409
        )
        ok = c.post(
            "/api/import/apply",
            json={"items": [{"pattern": "b.acme.test", "action": "out"}]},
            headers=W,
        )
        assert ok.status_code == 200 and ok.json()["added"] == [
            {"pattern": "b.acme.test", "action": "out"}
        ]
    finally:
        _idle(c)


def test_import_preview_errors_are_plain(c):
    r = c.post(
        "/api/import/preview",
        json={"platform": "hackerone", "mode": "paste", "text": "a,b\n1,2"},
        headers=W,
    )
    assert r.status_code == 400 and "HackerOne scope export" in r.json()["detail"]
    r = c.post(
        "/api/import/preview",
        json={"platform": "hackerone", "mode": "api", "handle": "acme"},
        headers=W,
    )
    assert r.status_code == 400
    r = c.post("/api/import/preview", json={"platform": "intigriti"}, headers=W)
    assert r.status_code == 400


# --------------------------------------------------------------------------- import: live fetch


@pytest.fixture
def h1_api(monkeypatch):
    """Serve the HackerOne fixtures behind the guard's transport, as api.hackerone.com would."""
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path, q = request.url.path, str(request.url.query)
        if (
            request.headers.get("authorization")
            != httpx.BasicAuth("hacker", "tok-123")._auth_header
        ):
            return httpx.Response(401, json={"errors": [{"title": "unauthorized"}]})
        if path == "/v1/hackers/programs/acme":
            return httpx.Response(
                200, json={"data": json.loads((FIX / "hackerone_program.json").read_text())}
            )
        if path == "/v1/hackers/programs/acme/structured_scopes":
            page = "2" if "page%5Bnumber%5D=2" in q or "page[number]=2" in q else "1"
            return httpx.Response(
                200, json=json.loads((FIX / f"hackerone_scopes_page{page}.json").read_text())
            )
        return httpx.Response(404)

    mock = httpx.MockTransport(handler)
    monkeypatch.setattr(guard.GuardTransport, "_transport", lambda self, url: mock)
    return seen


def test_hackerone_api_import_pages_through_and_keeps_the_token_out_of_logs(c, h1_api):
    r = c.post(
        "/api/import/preview",
        json={
            "platform": "hackerone",
            "mode": "api",
            "handle": "acme",
            "username": "hacker",
            "token": "tok-123",
        },
        headers=W,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["program"]["handle"] == "acme" and "X-Bug-Bounty" in body["program"]["policy"]
    assert body["counts"]["in"] == 9 and body["counts"]["out"] == 5
    assert body["suggestions"]["rate"] == 5
    assert {req.url.host for req in h1_api} == {"api.hackerone.com"}
    assert len(h1_api) == 3  # program + two scope pages
    log = (config.active_workspace() / "requests.jsonl").read_text()
    assert "api.hackerone.com" in log and "tok-123" not in log and "hacker:" not in log
    assert "tok-123" not in r.text


def test_hackerone_bad_credentials_and_dry_run(c, h1_api):
    r = c.post(
        "/api/import/preview",
        json={
            "platform": "hackerone",
            "mode": "api",
            "handle": "acme",
            "username": "hacker",
            "token": "wrong",
        },
        headers=W,
    )
    assert (
        r.status_code == 502
        and "refused the credentials" in r.json()["detail"]
        and "wrong" not in r.text
    )
    guard.configure(dry_run=True)
    r = c.post(
        "/api/import/preview",
        json={
            "platform": "hackerone",
            "mode": "api",
            "handle": "acme",
            "username": "hacker",
            "token": "tok-123",
        },
        headers=W,
    )
    assert r.status_code == 502 and "Dry-run" in r.json()["detail"]


def test_platform_client_only_reaches_platform_apis(c):
    import asyncio

    async def go():
        async with guard.platform_client() as cl:
            with pytest.raises(guard.OutOfScopeError):
                await cl.get("https://acme.test/")

    asyncio.run(go())


def test_bad_handles_never_leave_the_machine(c, h1_api):
    r = c.post(
        "/api/import/preview",
        json={
            "platform": "hackerone",
            "mode": "api",
            "handle": "../users/me",
            "username": "hacker",
            "token": "tok-123",
        },
        headers=W,
    )
    assert r.status_code == 502 and h1_api == []


def test_page_has_setup_views(c):
    """The served page carries the Program tab and the import dialog; the script wires them up."""
    html = c.get("/").text
    assert 'data-tab="program"' in html and 'id="imp-modal"' in html
    assert 'id="imp-token" type="password"' in html
    js = c.get("/static/app.js").text
    for name in ("renderProgram", "openImport", "/api/import/preview", "/api/scope/check",
                 "/api/scope/bulk", "/api/scope/validate"):
        assert name in js
    assert "mewtwo program set" not in js   # setup no longer points at the terminal


# --------------------------------------------------------------------------- real-world edge cases
# From running the importer over 27 public HackerOne programs' published scopes; see
# tests/fixtures/scope/README.md.


@pytest.mark.parametrize(
    "pattern,expected",
    [
        ("example.com.", "example.com"),
        ("*.example.com.", "*.example.com"),
        ("münchen.example", "xn--mnchen-3ya.example"),
        ("example.com/api?x=1", "example.com/api"),
        ("http://example.com/app#/home", "http://example.com/app"),
        ("https://*.usercontent.example.com/", "https://*.usercontent.example.com"),
    ],
)
def test_patterns_are_normalised(pattern, expected):
    assert guard.validate_pattern(pattern)["pattern"] == expected


@pytest.mark.parametrize(
    "pattern", ["*/xmlrpc.php", "*example.com", "example.*", "*legacy.example"])
def test_blocks_may_be_broader_than_allow_rules(pattern):
    with pytest.raises(ValueError):
        guard.validate_pattern(pattern)
    assert guard.validate_pattern(pattern, block=True)["pattern"] == pattern


@pytest.mark.parametrize("pattern", ["*", "*.*", "*/", "a..example.com", "ftp://example.com"])
def test_blocks_still_need_a_real_pattern(pattern):
    with pytest.raises(ValueError):
        guard.validate_pattern(pattern, block=True)


def _edge(platform="hackerone"):
    if platform == "hackerone":
        items = si.parse_hackerone_csv((FIX / "hackerone_edge_cases.csv").read_text())
    else:
        items = si.parse_bugcrowd_json(
            json.loads((FIX / "bugcrowd_scope_changelog.json").read_text()))
    return si.classify(items, platform)


def test_hackerone_edge_cases_become_the_right_rules():
    items = _edge()
    got = {(i.action, i.pattern) for i in items}
    assert {
        # comma separated lists, one rule each
        ("out", "oldbrand.test"), ("out", "*.oldbrand.test"),
        ("out", "shop.partner.test"), ("out", "store.acme.test"),
        # a path blocked on every host, and a blocked path covers what's under it
        ("out", "*/xmlrpc.php*"), ("out", "acme.atlassian.test/jira/dashboard*"),
        # blocks keep their odd wildcards and lose their scheme
        ("out", "*solutions.acme.test"), ("out", "status.*.acme.test"), ("out", "dev*.games.test"),
        # tidied allow rules
        ("in", "https://*.usercontent.acme.test"), ("in", "api.acme.test"),
        ("in", "*.cloud.acme.test"), ("in", "xn--mnchen-3ya.acme.test"),
        ("in", "app.acme.test/api"), ("in", "http://portal.acme.test/app"),
        # an IP range as the CIDR blocks that cover exactly it
        ("in", "192.0.2.10/31"), ("in", "192.0.2.12/30"), ("in", "192.0.2.16/30"),
        ("in", "192.0.2.20/32"),
    } <= got
    by = {i.identifier: i for i in items}
    for ident in ("your-store.acme.test", "Other", "Teabrand", "acme.*", "*eats.acme.test",
                  "Third party apps - *.acme.test", "github.com/acme-retired", "acme.id",
                  "id635150066"):
        assert by[ident].action == "skip", ident
    assert "stand-in" in by["your-store.acme.test"].note
    assert "isn't a host name" in by["Teabrand"].note
    assert "every top-level domain" in by["acme.*"].note
    assert "query" in by["app.acme.test/api?version=2"].note
    assert "not eligible for a bounty" in by["*.games.test"].note
    # source code lists stay one listed item
    assert sum(1 for i in items if i.asset_type == "SOURCE_CODE") == 2


def test_partial_wildcards_in_scope_explain_the_risk():
    it = si.classify([si.ImportItem("*acmeeats.test", "WILDCARD")], "hackerone")[0]
    assert it.action == "skip" and "evilacmeeats.test" in it.note
    assert "*.acmeeats.test" in it.note
    # glued to a label under the program's own domain, it stays inside that domain
    ok = si.classify([si.ImportItem("*eats.acme.test", "WILDCARD")], "hackerone")[0]
    assert ok.action == "in" and ok.pattern == "*eats.acme.test"


def test_long_ip_ranges_are_not_expanded():
    items = si.classify([si.ImportItem("1.0.0.0-200.0.0.0", "CIDR")], "hackerone")
    assert len(items) == 1 and items[0].action == "skip"
    ten = si.classify([si.ImportItem("10.0.0.0-10.255.255.255", "CIDR")], "hackerone")
    assert [(i.action, i.pattern) for i in ten] == [("in", "10.0.0.0/8")]


def test_edge_case_rules_do_what_the_program_says():
    items = _edge()
    scope = guard.Scope.from_patterns([i.pattern for i in items if i.action == "in"],
                                      [i.pattern for i in items if i.action == "out"])
    assert scope.allows("https://api.acme.test/v1")
    assert scope.allows("https://img.usercontent.acme.test/a.png")
    assert not scope.allows("http://img.usercontent.acme.test/a.png")  # https only
    assert scope.allows("http://192.0.2.15/")
    assert not scope.allows("http://192.0.2.21/")
    assert not scope.allows("https://acme.atlassian.test/jira/dashboard/view/1")
    assert not scope.allows("https://oldbrand.test/")
    assert scope.allows("https://app.acme.test/api")


def test_bugcrowd_changelog_layout():
    items = _edge("bugcrowd")
    got = {(i.action, i.pattern) for i in items}
    assert {
        ("in", "*.acme.test"), ("in", "*.saas.acme.test"),
        ("in", "198.51.100.0/24"), ("in", "203.0.113.5"),
        ("in", "help.acme.test"), ("in", "docs.acme.test"),
        ("out", "blog.acme.test"), ("out", "*legacy.acme.test"), ("out", "api.acme.test/v2*"),
    } <= got
    api = [i for i in items if "api.acme.test" in i.identifier]
    # listed in and out of scope: out wins, even though only the in-scope one had a scheme
    assert sorted(i.action for i in api) == ["out", "skip"]
    by = {i.identifier: i for i in items}
    assert by["your-instance.hosted.acme.test"].action == "skip"
    assert by["Everything else on our infrastructure"].action == "skip"
    assert by["Acme Desktop"].action == "skip"


def test_out_of_scope_form_accepts_a_block_only_pattern(c):
    ok = c.get("/api/scope/validate", params={"pattern": "*/xmlrpc.php", "block": "1"}).json()
    assert ok["ok"] and ok["pattern"] == "*/xmlrpc.php"
    assert not c.get("/api/scope/validate", params={"pattern": "*/xmlrpc.php"}).json()["ok"]
    r = c.post("/api/scope", json={"pattern": "*/xmlrpc.php", "scope_type": "out"}, headers=W)
    assert r.status_code == 200
    bad = c.post("/api/scope", json={"pattern": "*example.test", "scope_type": "in"}, headers=W)
    assert bad.status_code == 400
    rule = next(x for x in c.get("/api/scope").json() if x["pattern"] == "*/xmlrpc.php")
    # turning a block-only pattern into an allow rule is refused
    flip = c.patch(f"/api/scope/{rule['id']}", json={"scope_type": "in"}, headers=W)
    assert flip.status_code == 400
    applied = c.post("/api/import/apply", json={"items": [
        {"pattern": "*legacy.acme.test", "action": "out"},
        {"pattern": "*legacy.acme.test", "action": "in"}]}, headers=W).json()
    assert applied["added"] == [{"pattern": "*legacy.acme.test", "action": "out"}]

"""v0.5: app model from captured traffic + authorization matrix against the lab's logged-in area."""
import json
import sqlite3

import httpx
import pytest

from mewtwo import config

PATHS = ["/api/orders?id=1", "/api/me", "/api/profile?id=1", "/admin/users", "/public/news"]


def capture_har(lab: str, cookie: str, paths=PATHS) -> dict:
    """What a browser dev-tools 'Save all as HAR' would contain after alice clicks around."""
    entries = []
    with httpx.Client() as c:
        for p in paths:
            r = c.get(f"http://{lab}{p}", headers={"Cookie": cookie}, follow_redirects=False)
            entries.append({
                "request": {"method": "GET", "url": f"http://{lab}{p}",
                            "headers": [{"name": "Cookie", "value": cookie}, {"name": "Accept", "value": "*/*"}]},
                "response": {"status": r.status_code,
                             "content": {"mimeType": r.headers.get("content-type", ""), "text": r.text}},
            })
    return {"log": {"version": "1.2", "entries": entries}}


@pytest.fixture
def workspace(cli, mewtwo_home, lab, tmp_path):
    cli("init", "Lab Auth", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")
    har = tmp_path / "alice.har"
    har.write_text(json.dumps(capture_har(lab, "session=alice")))
    r = cli("app", "import", str(har), "--session", "alice")
    assert r.exit_code == 0, r.output
    return lab


def test_import_builds_endpoints(cli, workspace):
    r = cli("app", "endpoints")
    assert r.exit_code == 0, r.output
    from mewtwo.db import get_db
    from mewtwo.modules.app.model import endpoints

    db_ = get_db(config.db_path())
    eps = {e["template"]: e for e in endpoints(db_, list(db_["targets"].rows)[0]["id"])}
    assert {"/api/orders", "/admin/users", "/api/me"} <= set(eps)
    assert "id" in eps["/api/orders"]["id_params"]
    db = sqlite3.connect(config.db_path())
    assert db.execute("select count(*) from traffic where session='alice'").fetchone()[0] == len(PATHS)


def test_template_path():
    from mewtwo.modules.app.model import template_path

    assert template_path("/api/orders/123/items/550e8400-e29b-41d4-a716-446655440000") == "/api/orders/{id}/items/{uuid}"


def test_authz_finds_idor_and_bac_only(cli, workspace):
    assert cli("authz", "session", "add", "bob", "--header", "Cookie: session=bob").exit_code == 0
    r = cli("authz", "run")
    assert r.exit_code == 0, r.output
    db = sqlite3.connect(config.db_path())
    titles = [t for (t,) in db.execute("select title from findings")]
    joined = "\n".join(titles)
    assert any("bob gets alice's response" in t and "/api/orders" in t for t in titles), joined
    assert any("bob gets alice's response" in t and "/admin/users" in t for t in titles), joined
    for clean in ("/api/me", "/api/profile", "/public/news"):
        assert not any(clean in t for t in titles), joined
    verdicts = dict(db.execute("select url || '|' || session, verdict from authz_results").fetchall())
    assert verdicts[f"http://{workspace}/public/news|anonymous"] == "public"
    assert verdicts[f"http://{workspace}/api/profile?id=1|bob"] == "denied"
    assert verdicts[f"http://{workspace}/api/me|bob"] == "different"
    assert cli("authz", "matrix").exit_code == 0


def test_authz_never_replays_unsafe_methods_by_default(cli, workspace, tmp_path, lab):
    har = {"log": {"entries": [{
        "request": {"method": "POST", "url": f"http://{lab}/api/orders?id=1",
                    "headers": [{"name": "Cookie", "value": "session=alice"}], "postData": {"text": "x=1"}},
        "response": {"status": 200, "content": {"mimeType": "application/json", "text": "{}"}},
    }]}}
    f = tmp_path / "post.har"
    f.write_text(json.dumps(har))
    cli("app", "import", str(f), "--session", "alice")
    cli("authz", "run")
    db = sqlite3.connect(config.db_path())
    assert db.execute("select count(*) from authz_results where method='POST'").fetchone()[0] == 0


def test_authz_respects_scope(cli, workspace, tmp_path):
    har = {"log": {"entries": [{
        "request": {"method": "GET", "url": "https://out-of-scope.example/api/x",
                    "headers": [{"name": "Cookie", "value": "session=alice"}]},
        "response": {"status": 200, "content": {"mimeType": "application/json", "text": "{}"}},
    }]}}
    f = tmp_path / "oos.har"
    f.write_text(json.dumps(har))
    r = cli("app", "import", str(f), "--session", "alice")
    assert "out of scope" in r.output
    cli("authz", "run")
    db = sqlite3.connect(config.db_path())
    assert db.execute("select count(*) from authz_results where url like '%out-of-scope%'").fetchone()[0] == 0


def test_parse_burp_xml():
    import base64

    from mewtwo.modules.app.model import parse_burp

    req = base64.b64encode(b"GET /api/orders?id=1 HTTP/1.1\r\nHost: shop.example\r\nCookie: s=1\r\n\r\n").decode()
    resp = base64.b64encode(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"order": "1"}').decode()
    xml = f"""<?xml version="1.0"?><items><item><url>https://shop.example/api/orders?id=1</url>
    <method>GET</method><status>200</status><mimetype>JSON</mimetype>
    <request base64="true">{req}</request><response base64="true">{resp}</response></item></items>"""
    [e] = parse_burp(xml, session="alice")
    assert e["template"] == "/api/orders" and e["status"] == 200 and '"order"' in e["resp_body"]
    assert json.loads(e["req_headers_json"])["Cookie"] == "s=1"

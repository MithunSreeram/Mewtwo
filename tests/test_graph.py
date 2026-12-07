"""v1.1: attack graph built from stored data; chains are ranked hypotheses; secret values never leave the DB."""
import json

from mewtwo import config
from mewtwo.db import get_db

from .test_authz import workspace  # noqa: F401  (fixture: lab workspace with alice's traffic)

SECRET = "AKIAZZZZFAKEFAKE1234"


def _db_tid():
    db = get_db(config.db_path())
    return db, list(db["targets"].rows)[0]["id"]


def _seed(lab):
    """Things recon/hunt would have stored: a JS key, an open port, an XSS and an SSRF finding."""
    db, tid = _db_tid()
    host = lab.split(":")[0]
    db["js_secrets"].insert({"id": "s1", "target_id": tid, "source_url": f"http://{lab}/app.js",
                             "secret_type": "aws_access_key", "value": SECRET, "confidence": "high"})
    db["ports"].insert({"id": "p1", "target_id": tid, "host": host, "port": 6379, "protocol": "tcp",
                        "service": "redis", "version": "6.0.5", "banner": ""})
    for fid, vc, path in (("f1", "xss", "/public/news"), ("f2", "ssrf", "/api/me")):
        db["findings"].insert({"id": fid, "target_id": tid, "title": f"{vc} on {path}", "vuln_class": vc,
                               "severity": "high", "status": "draft", "url": f"http://{lab}{path}"})
    return db, tid


def test_graph_build_and_chains(cli, workspace):  # noqa: F811
    assert cli("authz", "session", "add", "bob", "--header", "Cookie: session=bob").exit_code == 0
    assert cli("authz", "run").exit_code == 0
    db, tid = _seed(workspace)
    from mewtwo.modules.graph.build import build, chains

    g = build(db, tid)
    s = g.stats()
    assert s["nodes"]["endpoint"] >= 5 and s["nodes"]["identity"] >= 2 and s["nodes"]["secret"] == 1
    assert s["edges"]["ACCESS"] > 0 and s["edges"]["AFFECTS"] >= 4   # 2 seeded + 2 from authz run

    titles = [c["title"] for c in chains(g)]
    joined = "\n".join(titles)
    assert any("bob reads alice's data" in t and "/api/orders" in t for t in titles), joined
    assert not any("bob reads" in t and "/api/me" in t for t in titles), joined    # different = no chain
    assert any(t.startswith("Leaked aws_access_key") for t in titles), joined
    assert any("xss on /public/news" in t and "logged-in" in t for t in titles), joined
    assert any("ssrf on /api/me" in t and "internal" in t for t in titles), joined
    assert any("redis 6.0.5" in t for t in titles), joined
    scores = [c["score"] for c in chains(g)]
    assert scores == sorted(scores, reverse=True)


def test_graph_cli_and_exports_never_leak_secret_values(cli, workspace, tmp_path):  # noqa: F811
    _seed(workspace)
    for args in (("graph",), ("graph", "chains"), ("graph", "show", "orders")):
        r = cli(*args)
        assert r.exit_code == 0, r.output
        assert SECRET not in r.output
    for fmt in ("json", "cypher", "dot"):
        out = tmp_path / f"g.{fmt}"
        r = cli("graph", "export", "--format", fmt, "-o", str(out))
        assert r.exit_code == 0, r.output
        text = out.read_text()
        assert SECRET not in text and "aws_access_key" in text
    data = json.loads((tmp_path / "g.json").read_text())
    ids = {n["id"] for n in data["nodes"]}
    assert all(e["from"] in ids and e["to"] in ids for e in data["edges"])
    assert "MERGE (n:Endpoint" in (tmp_path / "g.cypher").read_text()


def test_analyst_context_includes_chains(cli, workspace):  # noqa: F811
    db, tid = _seed(workspace)
    from mewtwo.modules.ideas.board import analyst_context

    ctx = analyst_context(db, tid)
    assert ctx["attack_chains"] and SECRET not in json.dumps(ctx)


def test_bare_command_shows_banner(cli, mewtwo_home):
    r = cli()
    assert r.exit_code == 0 and "attacker mindset" in r.output

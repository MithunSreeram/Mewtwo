"""v0.6: recon snapshots/diff and the ideas board (AI analyst with a fake client: no API, no traffic)."""
import json

from mewtwo import config
from mewtwo.db import get_db

from .test_authz import capture_har


def _db_tid():
    db = get_db(config.db_path())
    return db, list(db["targets"].rows)[0]["id"]


def test_snapshots_and_diff(cli, mewtwo_home, lab, tmp_path):
    cli("init", "Lab Ideas", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")
    for i, paths in enumerate([["/api/me"], ["/api/me", "/api/orders?id=1"]]):
        har = tmp_path / f"h{i}.har"
        har.write_text(json.dumps(capture_har(lab, "session=alice", paths)))
        assert cli("app", "import", str(har), "--session", "alice").exit_code == 0
    from mewtwo.modules.recon.snapshots import diff, history

    db, tid = _db_tid()
    snaps = history(db, tid)
    assert len(snaps) == 2
    d = diff(json.loads(snaps[0]["data_json"]), json.loads(snaps[1]["data_json"]))
    assert any("/api/orders" in e for e in d["endpoints"]["added"])
    assert any("?id" in p for p in d["parameters"]["added"])
    r = cli("recon", "diff")
    assert r.exit_code == 0, r.output
    assert "orders" in r.output


def test_ideas_crud_and_suggest(cli, mewtwo_home, lab, tmp_path):
    cli("init", "Lab Ideas2", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    har = tmp_path / "a.har"
    har.write_text(json.dumps(capture_har(lab, "session=alice", ["/api/orders?id=1"])))
    cli("app", "import", str(har), "--session", "alice")

    assert cli("ideas", "add", "can bob read alice's orders?", "-e", "GET /api/orders", "--priority", "high").exit_code == 0
    from mewtwo.modules.ideas import board

    db, tid = _db_tid()
    rows = board.listing(db, tid)
    assert len(rows) == 1 and rows[0]["source"] == "me"
    r = cli("ideas", "set", rows[0]["id"][:8], "--status", "testing", "--note", "tried id=2")
    assert r.exit_code == 0, r.output
    row = board.find(db, tid, rows[0]["id"][:8])
    assert row["status"] == "testing" and "tried id=2" in row["notes"]

    seen = {}

    class FakeAI:
        def suggest_ideas(self, context, max_ideas=10):
            seen.update(context)
            return {"ideas": [
                {"endpoint": "GET /api/orders", "hypothesis": "Can bob read alice's orders?", "rationale": "dup",
                 "priority": "high"},
                {"endpoint": "GET /api/orders", "hypothesis": "Does id accept negative or array values?",
                 "rationale": "numeric id param", "priority": "medium"},
            ]}

    ids = board.suggest(db, tid, FakeAI())
    assert len(ids) == 1  # duplicate of an existing idea is skipped
    assert any(e["template"] == "/api/orders" and "id" in e["id_params"] for e in seen["endpoints"])
    assert "session=alice" not in json.dumps(seen)  # no cookies/bodies sent to the analyst
    assert board.find(db, tid, ids[0][:8])["source"] == "ai"

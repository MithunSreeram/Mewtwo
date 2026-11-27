"""v1.0: report studio — reproduce through the guard, checklist gates submit, drafts with curl, no auto-submit."""
import sqlite3

import pytest

from mewtwo import config

from .test_authz import workspace  # noqa: F401  (fixture: alice's traffic imported into a lab workspace)
from .test_hunt_lab import hunted  # noqa: F401


def _fid(where):
    db = sqlite3.connect(config.db_path())
    return db.execute(f"select id from findings where {where}").fetchone()[0][:8]


@pytest.fixture
def idor(cli, workspace):  # noqa: F811
    cli("authz", "session", "add", "bob", "--header", "Cookie: session=bob")
    assert cli("authz", "run").exit_code == 0
    return _fid("title like '%bob gets%/api/orders%'")


def test_submit_blocked_until_checklist_green(cli, idor):
    r = cli("report", "submit", idor, "--platform", "hackerone")
    assert r.exit_code == 1 and "reproduced_twice" in r.output and "dup_searched" in r.output

    r = cli("findings", "reproduce", idor, "--times", "2")
    assert r.exit_code == 0 and "2/2 runs reproduced" in r.output, r.output
    cli("findings", "status", idor, "confirmed")
    cli("report", "impact", idor, "Any logged-in user can read every other customer's orders, addresses and totals.")
    cli("report", "check", idor, "dup_searched", "--note", "no public reports for orders")
    assert cli("report", "checklist", idor).exit_code == 1  # verified_by_hand still missing
    cli("report", "check", idor, "verified_by_hand")
    assert cli("report", "checklist", idor).exit_code == 0

    r = cli("report", "submit", idor, "--platform", "hackerone", "--mark-reported")
    assert r.exit_code == 0, r.output
    assert "## Steps To Reproduce" in r.output and "curl -i -s -X GET" in r.output
    assert "session=bob" not in r.output and "<COOKIE_OF_TEST_ACCOUNT>" in r.output
    db = sqlite3.connect(config.db_path())
    assert db.execute(f"select status from findings where id like '{idor}%'").fetchone()[0] == "reported"


def test_reproduce_fails_when_bug_is_gone(cli, idor):
    import json

    from mewtwo.db import get_db

    db = get_db(config.db_path())
    row = next(db["findings"].rows_where("id like ?", [idor + "%"]))
    ev = json.loads(row["evidence_json"])
    for e in ev:
        if e["kind"] == "response" and e["content"].startswith("HTTP/"):
            e["content"] = e["content"].replace("200 OK", "200 OK", 1) + "\nCHANGED-SINCE-EVIDENCE" * 400
    db["findings"].update(row["id"], {"evidence_json": json.dumps(ev)})
    r = cli("findings", "reproduce", idor, "--times", "1")
    assert "0/1 runs reproduced" in r.output, r.output


def test_reproduce_respects_scope_and_dry_run(cli, idor):
    r = cli("--dry-run", "findings", "reproduce", idor, "--times", "1")
    assert "dry-run" in r.output and "0/1" in r.output
    cli("scope", "add", "127.0.0.1", "--type", "out")
    r = cli("findings", "reproduce", idor, "--times", "1")
    assert "0/1" in r.output and ("scope" in r.output.lower())
    r = cli("report", "checklist", idor)
    assert r.exit_code == 1 and "not in scope" in r.output


def test_excluded_vuln_blocks_submit(cli, idor):
    cli("program", "set", "--exclude-vuln", "IDOR")
    r = cli("report", "checklist", idor)
    assert r.exit_code == 1 and "program excludes: IDOR" in r.output


def test_bugcrowd_draft_from_hunt_finding(cli, hunted, tmp_path):  # noqa: F811
    fid = _fid("vuln_class='XSS' and url like '%/search%'")
    r = cli("findings", "reproduce", fid, "--times", "2")
    assert "2/2" in r.output, r.output
    out = tmp_path / "bc.md"
    r = cli("report", "draft", fid, "--platform", "bugcrowd", "-o", str(out))
    assert r.exit_code == 0, r.output
    text = out.read_text()
    assert "**VRT:** Cross-Site Scripting" in text and "curl -i -s -X GET" in text and "/search" in text

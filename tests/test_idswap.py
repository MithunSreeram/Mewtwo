"""v1.6: the cross-account id-swap probe (BOLA / IDOR).

Active and symmetric, against the real local lab (tests/lab/app.py): two accounts (alice, bob) log
in for real, and each tries to read the other's objects. The lab's `/api/orders?id=` has no owner
check (any logged-in user reads any order → BOLA), while `/api/profile?id=` checks ownership (403
for others → a proper denial, no finding) and `/public/news` is the same for everyone (public, no
finding). Every request goes through the scope guard, and the probe only ever sends safe GETs.
"""

from __future__ import annotations

import asyncio
import sqlite3

import httpx
import pytest

from mewtwo import config, guard
from mewtwo.db import get_db
from mewtwo.models.authz import ObjectRef
from mewtwo.models.surface import AttackVector, VectorCategory
from mewtwo.modules.authz import idswap
from mewtwo.storage.authz import ObjectRepository
from mewtwo.storage.findings import FindingRepository
from mewtwo.storage.surface import SurfaceRepository


# --------------------------------------------------------------------------- fixtures

def _target_id():
    return list(get_db(config.db_path())["targets"].rows)[0]["id"]


@pytest.fixture
def two_accounts(cli, mewtwo_home, lab):
    """A lab workspace with alice + bob login profiles and each account's own objects registered."""
    cli("init", "Lab IDOR", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")
    for name, pw in (("alice", "alicepw"), ("bob", "bobpw")):
        r = cli("auth", "profile", "add", name, "--login-url", f"http://{lab}/login",
                "--username", name, "--password", pw, "--token-json-path", "access_token")
        assert r.exit_code == 0, r.output
    # alice owns order 1 / profile 1; bob owns order 2 / profile 2.
    for owner, oid in (("alice", "1"), ("bob", "2")):
        assert cli("authz", "object", "add", f"http://{lab}/api/orders?id={oid}",
                   "--owner", owner, "--label", f"{owner}'s order").exit_code == 0
        assert cli("authz", "object", "add", f"http://{lab}/api/profile?id={oid}",
                   "--owner", owner).exit_code == 0
    guard.configure(dry_run=False, policy=None)  # load the lab scope for direct-call tests
    return lab


# --------------------------------------------------------------------------- model / unit

def test_object_ref_template_host_and_safety():
    o = ObjectRef(target_id="t", owner="alice", url="http://h.example/api/orders?id=1")
    assert o.template() == "/api/orders"
    assert o.host() == "h.example"
    assert o.is_safe()
    assert not ObjectRef(target_id="t", owner="a", url="http://h/x", method="DELETE").is_safe()


def test_object_add_rejects_unsafe_method(two_accounts):
    # the CLI must refuse a state-changing method (the probe is read-only)
    from mewtwo.cli import cli as root
    from click.testing import CliRunner
    res = CliRunner().invoke(root, ["authz", "object", "add", f"http://{two_accounts}/api/orders?id=1",
                                    "--owner", "alice", "--method", "DELETE"], catch_exceptions=False)
    assert res.exit_code != 0
    assert "read-only" in res.output.lower()


def test_static_auth_is_host_bound():
    a = idswap._StaticAuth({"Cookie": "session=alice"}, {"app.example"})
    bound = httpx.Request("GET", "http://app.example/x")
    list(a.auth_flow(bound))
    assert "session=alice" in bound.headers.get("cookie", "")
    off = httpx.Request("GET", "http://other.example/x")
    list(a.auth_flow(off))
    assert "cookie" not in off.headers


# --------------------------------------------------------------------------- the probe

def test_idswap_finds_bola_in_both_directions_and_clears_protected(two_accounts):
    counts, findings = asyncio.run(idswap.run_idswap(get_db(config.db_path()), _target_id()))
    titles = [f.title for f in findings]
    joined = "\n".join(titles)
    # alice can read bob's order, and bob can read alice's order.
    assert any("alice can read bob's object" in t and "/api/orders" in t for t in titles), joined
    assert any("bob can read alice's object" in t and "/api/orders" in t for t in titles), joined
    # the ownership-checked profile endpoint is a proper denial: never reported.
    assert not any("/api/profile" in t for t in titles), joined
    assert counts["findings"] == 2
    assert counts["leaks"] == 2

    # crossref verdicts: orders leak, profile denied.
    db = sqlite3.connect(config.db_path())
    verdicts = dict(db.execute("select template || '|' || as_account, verdict from authz_crossref").fetchall())
    assert verdicts.get("/api/orders|bob") == "leak"
    assert verdicts.get("/api/orders|alice") == "leak"
    assert verdicts.get("/api/profile|bob") == "denied"
    assert verdicts.get("/api/profile|alice") == "denied"

    # the findings are IDOR drafts with the owner's and attacker's responses as evidence.
    f = next(f for f in findings if "alice can read bob's" in f.title)
    assert f.vuln_class == "IDOR" and f.severity.value == "high"
    assert "authz-idswap" in f.tags
    assert any(e.kind == "response" for e in f.evidence)


def test_idswap_is_read_only(two_accounts):
    """Non-destructive: the probe only ever sends safe GETs. The one POST is the login itself."""
    asyncio.run(idswap.run_idswap(get_db(config.db_path()), _target_id()))
    import json
    log = (config.require_active_workspace() / "requests.jsonl")
    sent = [json.loads(line) for line in log.read_text().splitlines()
            if json.loads(line).get("action") == "sent"]
    # Nothing destructive ever leaves the guard, and every object fetch is a GET; only /login is POSTed.
    assert not any(e["method"] in ("PUT", "PATCH", "DELETE") for e in sent), sent
    assert all(e["method"] == "GET" for e in sent if "/login" not in e["url"]), sent
    assert all(e["method"] in ("GET", "POST") for e in sent), sent


def test_idswap_suppresses_public_endpoints(two_accounts):
    """A public object (same for everyone, even logged out) is not a finding for either account."""
    db = get_db(config.db_path())
    repo = ObjectRepository(db)
    repo.upsert(ObjectRef(target_id=_target_id(), owner="alice", url=f"http://{two_accounts}/public/news"))
    repo.upsert(ObjectRef(target_id=_target_id(), owner="bob", url=f"http://{two_accounts}/public/news"))
    counts, findings = asyncio.run(idswap.run_idswap(db, _target_id(), only_templates=["/public/news"]))
    assert counts["public"] >= 1
    assert not any("/public/news" in f.title for f in findings)


def test_idswap_dry_run_sends_nothing(two_accounts):
    guard.configure(dry_run=True, policy=None)
    try:
        counts, findings = asyncio.run(idswap.run_idswap(get_db(config.db_path()), _target_id()))
    finally:
        guard.configure(dry_run=False, policy=None)
    assert counts["findings"] == 0 and counts["objects"] == 0
    db = sqlite3.connect(config.db_path())
    assert db.execute("select count(*) from authz_crossref").fetchone()[0] == 0


def test_idswap_needs_two_owners(cli, mewtwo_home, lab):
    cli("init", "Solo", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")
    cli("auth", "profile", "add", "alice", "--login-url", f"http://{lab}/login",
        "--username", "alice", "--password", "alicepw")
    cli("authz", "object", "add", f"http://{lab}/api/orders?id=1", "--owner", "alice")
    guard.configure(dry_run=False, policy=None)
    counts, findings = asyncio.run(idswap.run_idswap(get_db(config.db_path()), _target_id()))
    assert counts["objects"] == 0 and not findings


def test_idswap_respects_scope(two_accounts):
    """An object on an out-of-scope host is refused by the guard, never fetched."""
    db = get_db(config.db_path())
    ObjectRepository(db).upsert(ObjectRef(target_id=_target_id(), owner="alice",
                                          url="https://out-of-scope.example/api/orders?id=1"))
    ObjectRepository(db).upsert(ObjectRef(target_id=_target_id(), owner="bob",
                                          url="https://out-of-scope.example/api/orders?id=2"))
    asyncio.run(idswap.run_idswap(db, _target_id(), only_templates=["/api/orders"]))
    sdb = sqlite3.connect(config.db_path())
    # the owner baseline for the out-of-scope object is blocked, so it is recorded as an owner-error,
    # and nothing out of scope ever reaches the request log as 'sent'.
    import json
    log = (config.require_active_workspace() / "requests.jsonl")
    sent = [json.loads(line) for line in log.read_text().splitlines()
            if json.loads(line).get("action") == "sent"]
    assert not any("out-of-scope.example" in e["url"] for e in sent)


# --------------------------------------------------------------------------- CLI

def test_cli_idswap_reports_candidates(cli, two_accounts):
    r = cli("authz", "idswap")
    assert r.exit_code == 0, r.output
    db = sqlite3.connect(config.db_path())
    titles = [t for (t,) in db.execute("select title from findings")]
    assert sum("Broken object-level authorization" in t for t in titles) == 2, titles
    assert cli("authz", "object", "list").exit_code == 0


def test_cli_object_discover_from_traffic(cli, two_accounts, tmp_path):
    """`authz object discover` turns id-bearing 200 traffic into objects, owned by the session tag."""
    import json
    har = {"log": {"entries": [{
        "request": {"method": "GET", "url": f"http://{two_accounts}/api/orders?id=1",
                    "headers": [{"name": "Cookie", "value": "session=alice"}]},
        "response": {"status": 200, "content": {"mimeType": "application/json",
                                                 "text": '{"order":"1"}'}},
    }]}}
    f = tmp_path / "alice.har"
    f.write_text(json.dumps(har))
    cli("app", "import", str(f), "--session", "alice")
    r = cli("authz", "object", "discover")
    assert r.exit_code == 0, r.output
    objs = ObjectRepository(get_db(config.db_path())).for_target(_target_id())
    assert any(o.discovered and o.owner == "alice" and "/api/orders" in o.url for o in objs)


# --------------------------------------------------------------------------- planner tie-in

class _NoAI:
    """Stands in for the model; the id-swap objective must never call it."""

    def plan_tests(self, *a, **k):
        raise AssertionError("the id-swap objective must not call the AI payload planner")

    def triage_finding(self, *a, **k):
        raise AssertionError("no triage expected for the id-swap objective")


def _make_orders_vector_and_plan(lab):
    """An authorization attack vector on /api/orders plus a one-objective plan that names it."""
    from mewtwo.modules.plan.objective import Objective
    from mewtwo.storage.plan import PlanRepository

    db = get_db(config.db_path())
    tid = _target_id()
    vector = AttackVector(target_id=tid, category=VectorCategory.AUTHORIZATION,
                          title="Orders object reference", description="BOLA candidate",
                          url=f"http://{lab}/api/orders?id=1", parameters=["id"])
    SurfaceRepository(db).upsert(vector)
    obj = Objective(id="o1", target_id=tid, vector_id=vector.id, bug_class="BOLA",
                    title="Check /api/orders for broken object-level authorization",
                    confirms_signal=["bola_orders"])
    PlanRepository(db).replace_for_target(tid, [obj])
    return vector.id


def test_plan_drives_idswap_for_an_authorization_objective(two_accounts):
    from mewtwo.modules.hunt.explore import run_explore
    from mewtwo.storage.plan import PlanRepository

    _make_orders_vector_and_plan(two_accounts)
    findings = asyncio.run(run_explore(
        _target_id(), config.db_path(), _NoAI(),
        evidence_dir=config.evidence_dir(), swap_accounts=["alice", "bob"],
    ))
    assert any("/api/orders" in f.title and "can read" in f.title for f in findings), [f.title for f in findings]

    # the objective recorded a finding and confirmed its signal, so dependents could unblock.
    obj = PlanRepository(get_db(config.db_path())).for_target(_target_id())[0]
    assert obj.status == "passed" and obj.outcome == "finding"
    assert "bola_orders" in obj.signals


def test_plan_idswap_blocked_without_registered_objects(cli, mewtwo_home, lab):
    """An authorization objective with no registered objects is marked blocked, not a false finding."""
    from mewtwo.modules.hunt.explore import run_explore
    from mewtwo.storage.plan import PlanRepository

    cli("init", "Lab IDOR2", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")
    for name, pw in (("alice", "alicepw"), ("bob", "bobpw")):
        cli("auth", "profile", "add", name, "--login-url", f"http://{lab}/login",
            "--username", name, "--password", pw, "--token-json-path", "access_token")
    guard.configure(dry_run=False, policy=None)
    _make_orders_vector_and_plan(lab)
    findings = asyncio.run(run_explore(
        _target_id(), config.db_path(), _NoAI(),
        evidence_dir=config.evidence_dir(), swap_accounts=["alice", "bob"],
    ))
    assert not findings
    obj = PlanRepository(get_db(config.db_path())).for_target(_target_id())[0]
    assert obj.status == "blocked"

"""v1.2: autonomous mode. Drives Mewtwo's own phases inside the guard, honours level + budget, never submits,
and runs rule-based with no AI key (the test env has none)."""
import sqlite3

from mewtwo import config

from .test_authz import workspace  # noqa: F401  (lab workspace with alice's traffic imported)


def _findings(n_db):
    db = sqlite3.connect(n_db)
    try:
        return [t for (t,) in db.execute("select title from findings")]
    finally:
        db.close()


def test_observe_sends_no_traffic_and_plans(cli, workspace):  # noqa: F811
    before = (config.active_workspace() / "requests.jsonl")
    n_before = before.read_text().count("\n") if before.exists() else 0
    r = cli("auto", "--level", "observe")
    assert r.exit_code == 0, r.output
    assert "planning only" in r.output
    assert "rule-based" in r.output                      # no AI key → trial degrades, not disappears
    n_after = before.read_text().count("\n") if before.exists() else 0
    assert n_after == n_before                            # observe sent nothing


def test_safe_runs_authz_and_surfaces_chain(cli, workspace):  # noqa: F811
    assert cli("authz", "session", "add", "bob", "--header", "Cookie: session=bob").exit_code == 0
    r = cli("auto", "--level", "safe", "--yes")
    assert r.exit_code == 0, r.output
    titles = _findings(config.db_path())
    assert any("bob gets alice's response" in t and "/api/orders" in t for t in titles), titles
    assert "bob reads alice's data on GET /api/orders" in r.output
    assert "Nothing was submitted" in r.output


def test_hunt_is_active_only_and_runs(cli, workspace):  # noqa: F811
    """A mapped vector makes hunt applicable; it is gated to --level active and runs the checks there."""
    from mewtwo.db import get_db
    from mewtwo.modules.auto.agent import Level, plan

    db = get_db(config.db_path())
    target = dict(list(db["targets"].rows)[0])
    db["attack_vectors"].insert({"id": "v1", "target_id": target["id"], "category": "client_side",
                                 "title": "q param", "description": "reflected q param",
                                 "url": f"http://{workspace}/search?q=test", "parameters_json": '["q"]',
                                 "risk_rating": "medium", "checked": 0}, pk="id")

    hunt = {a.phase: a for a in plan(db, target, Level.ACTIVE)}.get("hunt")
    assert hunt is not None and hunt.level == Level.ACTIVE and hunt.writes   # payloads = active only

    # safe level must NOT run it...
    cli("auto", "--level", "safe", "--yes")
    assert sqlite3.connect(config.db_path()).execute(
        "select checked from attack_vectors where id='v1'").fetchone()[0] == 0
    # ...active level does.
    r = cli("auto", "--level", "active", "--yes", "--max-time", "120")
    assert r.exit_code == 0, r.output
    assert sqlite3.connect(config.db_path()).execute(
        "select checked from attack_vectors where id='v1'").fetchone()[0] == 1


def test_budget_stops_before_running_phases(cli, workspace):  # noqa: F811
    r = cli("auto", "--level", "safe", "--yes", "--max-actions", "0")
    assert r.exit_code == 0, r.output
    assert "action budget reached" in r.output
    # nothing was run, so no new access-control findings
    assert not any("bob gets alice" in t for t in _findings(config.db_path()))


def test_declined_checkpoint_skips_phase(cli, workspace, monkeypatch):  # noqa: F811
    cli("authz", "session", "add", "bob", "--header", "Cookie: session=bob")
    monkeypatch.setattr("click.confirm", lambda *a, **k: False)   # say no at every checkpoint
    r = cli("auto", "--level", "safe")
    assert r.exit_code == 0, r.output
    assert "declined" in r.output
    assert not any("bob gets alice" in t for t in _findings(config.db_path()))

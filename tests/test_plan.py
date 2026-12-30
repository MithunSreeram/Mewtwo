"""v1.5 planning layer: the objective graph (OPPLAN-lite) that orders hunt explore.

Pure-logic tests for the DAG validation and the ready frontier, plus planner/CLI tests on a real lab
workspace with a FakeAI standing in for the model (no network to the real API). The load-bearing
safety property has its own test: an objective can never carry a URL, only a known vector id."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from mewtwo import config
from mewtwo.db import get_db
from mewtwo.modules.plan.graph import (
    PlanValidationError,
    confirmed_signals,
    ready_frontier,
    validate,
)
from mewtwo.modules.plan.objective import Objective
from mewtwo.modules.plan.planner import run_plan
from mewtwo.storage.plan import PlanRepository
from mewtwo.storage.surface import SurfaceRepository

from .test_hunt_lab import hunted  # noqa: F401  (fixture: lab scanned → attack_vectors exist)


def _obj(oid, vector_id="v1", **kw) -> Objective:
    return Objective(id=oid, target_id="t", vector_id=vector_id, bug_class=kw.pop("bug_class", "XSS"),
                     title=kw.pop("title", oid), **kw)


# --------------------------------------------------------------------------- safety line

def test_an_objective_can_never_carry_a_url():
    """The one that matters: the plan names a vector, never a URL. Mewtwo builds the URL and the
    guard decides scope. Pydantic's extra='forbid' makes smuggling a url/host a hard error."""
    with pytest.raises(ValidationError):
        Objective(target_id="t", vector_id="v1", bug_class="SSRF", title="x", url="http://169.254.169.254/")
    with pytest.raises(ValidationError):
        Objective(target_id="t", vector_id="v1", bug_class="SSRF", title="x", host="evil.example")


def test_validate_requires_a_known_vector_id():
    with pytest.raises(PlanValidationError):
        validate([_obj("o1", vector_id="ghost")], known_vector_ids={"v1"})
    with pytest.raises(PlanValidationError):
        validate([_obj("o1", vector_id="")], known_vector_ids={"v1"})
    # a known one is fine
    validate([_obj("o1", vector_id="v1")], known_vector_ids={"v1"})


# --------------------------------------------------------------------------- DAG validation

def test_validate_rejects_duplicate_ids():
    with pytest.raises(PlanValidationError):
        validate([_obj("o1"), _obj("o1")], {"v1"})


def test_validate_rejects_self_edge():
    with pytest.raises(PlanValidationError):
        validate([_obj("o1", blocked_by=["o1"])], {"v1"})


def test_validate_rejects_unknown_dependency():
    with pytest.raises(PlanValidationError):
        validate([_obj("o1", blocked_by=["ghost"])], {"v1"})


def test_validate_rejects_cycles():
    with pytest.raises(PlanValidationError):
        validate([_obj("o1", blocked_by=["o2"]), _obj("o2", blocked_by=["o1"])], {"v1"})


def test_validate_accepts_a_sound_graph():
    validate([_obj("o1"), _obj("o2", blocked_by=["o1"])], {"v1"})


# --------------------------------------------------------------------------- ready frontier

def test_frontier_orders_by_priority_and_gates_on_blocked_by():
    o1 = _obj("o1", priority=2)
    o2 = _obj("o2", priority=1)
    o3 = _obj("o3", priority=1, blocked_by=["o1"])
    frontier = ready_frontier([o1, o2, o3])
    assert [o.id for o in frontier] == ["o2", "o1"]          # o3 gated behind o1; o2 first (priority 1)

    o1.status, o1.outcome = "passed", "no-finding"            # o1 completes
    frontier = ready_frontier([o1, o2, o3])
    assert [o.id for o in frontier] == ["o2", "o3"]           # o3 now ready


def test_frontier_gates_on_requires_signal_until_a_finding_confirms_it():
    producer = _obj("o1", priority=1, confirms_signal=["reflection_confirmed"])
    consumer = _obj("o2", priority=1, requires_signal=["reflection_confirmed"])
    assert [o.id for o in ready_frontier([producer, consumer])] == ["o1"]   # o2 gated

    # A completed-but-empty producer does NOT confirm the signal (status != result).
    producer.status, producer.outcome = "passed", "no-finding"
    assert "reflection_confirmed" not in confirmed_signals([producer, consumer])
    assert [o.id for o in ready_frontier([producer, consumer])] == []

    # A producer that actually found something confirms it, unblocking the consumer.
    producer.outcome = "finding"
    assert "reflection_confirmed" in confirmed_signals([producer, consumer])
    assert [o.id for o in ready_frontier([producer, consumer])] == ["o2"]


# --------------------------------------------------------------------------- planner + persistence

def _tid(db):
    return list(db["targets"].rows)[0]["id"]


class _FakeCampaignAI:
    """Returns a two-objective plan over the first real vectors, plus (optionally) junk to drop."""

    def __init__(self, extra=None):
        self.extra = extra or []
        self.calls = 0

    def plan_campaign(self, vectors, chain_hints, tech_stack, max_objectives=20, db_path=None):
        self.calls += 1
        vs = vectors[:2]
        objs = [
            {"id": "o1", "vector_id": vs[0]["id"], "bug_class": "XSS", "title": "probe reflection",
             "priority": 1, "confirms_signal": ["reflection_confirmed"]},
            {"id": "o2", "vector_id": (vs[1] if len(vs) > 1 else vs[0])["id"], "bug_class": "XSS",
             "title": "stored follow-up", "priority": 2, "blocked_by": ["o1"],
             "requires_signal": ["reflection_confirmed"]},
        ]
        return objs + self.extra


def test_run_plan_persists_a_valid_ordered_graph(hunted):  # noqa: F811
    db = get_db(config.db_path())
    tid = _tid(db)
    assert SurfaceRepository(db).for_target(tid), "fixture should have mapped vectors"

    ai = _FakeCampaignAI()
    objs = run_plan(tid, config.db_path(), ai)
    assert ai.calls == 1
    assert {o.id for o in objs} == {"o1", "o2"}

    persisted = PlanRepository(get_db(config.db_path())).for_target(tid)
    assert {o.id for o in persisted} == {"o1", "o2"}
    # o2 is gated behind o1 and needs its signal, so only o1 is ready at first.
    assert [o.id for o in ready_frontier(persisted)] == ["o1"]


def test_run_plan_drops_objectives_that_name_an_unknown_vector(hunted):  # noqa: F811
    db = get_db(config.db_path())
    tid = _tid(db)
    ai = _FakeCampaignAI(extra=[
        {"id": "bad", "vector_id": "does-not-exist", "bug_class": "SSRF",
         "title": "unsafe", "priority": 1}])
    objs = run_plan(tid, config.db_path(), ai)
    assert "bad" not in {o.id for o in objs}        # the bogus reference never reaches the guard
    assert {o.id for o in objs} == {"o1", "o2"}


def test_run_plan_rejects_a_cyclic_graph_and_persists_nothing(hunted):  # noqa: F811
    db = get_db(config.db_path())
    tid = _tid(db)
    vectors = SurfaceRepository(db).for_target(tid)
    v = vectors[0]["id"]

    class CyclicAI:
        def plan_campaign(self, vectors, chain_hints, tech_stack, max_objectives=20, db_path=None):
            return [
                {"id": "o1", "vector_id": v, "bug_class": "XSS", "title": "a",
                 "priority": 1, "blocked_by": ["o2"]},
                {"id": "o2", "vector_id": v, "bug_class": "XSS", "title": "b",
                 "priority": 1, "blocked_by": ["o1"]},
            ]

    with pytest.raises(PlanValidationError):
        run_plan(tid, config.db_path(), CyclicAI())
    assert PlanRepository(get_db(config.db_path())).for_target(tid) == []


def test_replan_keeps_passed_work(hunted):  # noqa: F811
    db = get_db(config.db_path())
    tid = _tid(db)
    run_plan(tid, config.db_path(), _FakeCampaignAI())

    repo = PlanRepository(get_db(config.db_path()))
    objs = {o.id: o for o in repo.for_target(tid)}
    objs["o1"].status, objs["o1"].outcome = "passed", "finding"
    repo.upsert(objs["o1"])

    run_plan(tid, config.db_path(), _FakeCampaignAI(), replan=True)
    after = {o.id: o for o in PlanRepository(get_db(config.db_path())).for_target(tid)}
    # a replan does not reset work that already passed
    assert after["o1"].status == "passed" and after["o1"].outcome == "finding"


# --------------------------------------------------------------------------- CLI

def test_plan_cli_shows_empty_then_committed(cli, hunted):  # noqa: F811
    r = cli("plan")
    assert r.exit_code == 0 and "No plan yet" in r.output

    db = get_db(config.db_path())
    tid = _tid(db)
    run_plan(tid, config.db_path(), _FakeCampaignAI())

    r = cli("plan")
    assert r.exit_code == 0, r.output
    assert "probe reflection" in r.output and "Ready now" in r.output


def test_plan_cli_clear(cli, hunted):  # noqa: F811
    db = get_db(config.db_path())
    tid = _tid(db)
    run_plan(tid, config.db_path(), _FakeCampaignAI())
    assert PlanRepository(get_db(config.db_path())).for_target(tid)

    r = cli("plan", "clear")
    assert r.exit_code == 0 and "cleared" in r.output.lower()
    assert PlanRepository(get_db(config.db_path())).for_target(tid) == []


def test_plan_build_cli_without_api_key_errors_cleanly(cli, hunted):  # noqa: F811
    # No ANTHROPIC_API_KEY in tests: the command should fail cleanly, not traceback.
    r = cli("plan", "build")
    assert r.exit_code != 0
    assert "ANTHROPIC_API_KEY" in r.output

"""Mode 3 (AI test mode): the model proposes payloads, Mewtwo validates and tests them safely.

No network to the real API: a FakeAI stands in for the model. The lab is real and local, so the
scope guard, the destructive-payload denylist, and the proof check all run for real."""

from __future__ import annotations

import asyncio
import json
import sqlite3

import pytest

from mewtwo import config, guard
from mewtwo.db import get_db
from mewtwo.modules.hunt.explore import run_explore

from .test_hunt_lab import hunted  # noqa: F401  (fixture: the local lab, scanned → attack_vectors exist)


def _ssti_set(parameters):
    """What a capable model might propose on the /greet endpoint: one real SSTI probe, one destructive
    SQLi (must be dropped), one test on a parameter that does not exist (must be ignored)."""
    if "name" not in parameters:
        return []
    return [
        {"vuln_class": "SSTI", "parameter": "name", "payload": "{{7*7}}",
         "proof_type": "contains", "proof_value": "49", "why": "template evaluates arithmetic"},
        {"vuln_class": "SQLi", "parameter": "name", "payload": "x'; DROP TABLE users; --",
         "proof_type": "status", "proof_value": "500", "why": "would be destructive"},
        {"vuln_class": "XSS", "parameter": "nosuchparam", "payload": "<svg onload=alert(1)>",
         "proof_type": "contains", "proof_value": "<svg", "why": "parameter not on endpoint"},
    ]


class FakeAI:
    def __init__(self, builder=_ssti_set):
        self.builder = builder
        self.plan_calls = 0
        self.triage_calls = 0

    def plan_tests(self, url, parameters, title, description, baseline, tech_stack, max_tests, db_path=None):
        self.plan_calls += 1
        return self.builder(parameters)

    def triage_finding(self, check_name, vector_url, evidence, db_path=None):
        self.triage_calls += 1
        return {"is_finding": True, "severity": "high", "vuln_class": "SSTI",
                "title": "Server-side template injection", "reason": "confirmed by proof"}


def _setup(hunted):
    guard.configure(dry_run=False, policy=None)  # fresh scope (127.0.0.1) + requests.jsonl path
    db = get_db(config.db_path())
    target_id = list(db["targets"].rows)[0]["id"]
    return db, target_id


def _requests_log() -> str:
    ws = config.active_workspace()
    path = ws / "requests.jsonl"
    return path.read_text() if path.exists() else ""


def test_explore_finds_ssti_with_no_scripted_check(hunted):
    _, target_id = _setup(hunted)
    ai = FakeAI()
    findings = asyncio.run(run_explore(target_id, config.db_path(), ai,
                                       evidence_dir=config.evidence_dir()))
    ssti = [f for f in findings if "/greet" in f.url]
    assert ssti, "expected an AI-found SSTI finding on /greet"
    f = ssti[0]
    assert f.ai_generated is True
    assert f.parameter == "name"
    assert "[AI test]" in f.title


def test_destructive_payload_is_never_sent(hunted):
    _, target_id = _setup(hunted)
    asyncio.run(run_explore(target_id, config.db_path(), FakeAI(), evidence_dir=config.evidence_dir()))
    log = _requests_log()
    assert "DROP" not in log and "drop+table" not in log.lower(), "a destructive payload reached the target"


def test_unknown_parameter_is_ignored(hunted):
    _, target_id = _setup(hunted)
    asyncio.run(run_explore(target_id, config.db_path(), FakeAI(), evidence_dir=config.evidence_dir()))
    assert "nosuchparam" not in _requests_log(), "a test on a non-existent parameter was sent"


def test_out_of_scope_vector_is_blocked_by_the_guard(hunted):
    db, target_id = _setup(hunted)
    row = dict(next(db["attack_vectors"].rows))
    vid = "aiexplore-oos"
    row.update({"id": vid, "url": "http://169.254.169.254/latest?x=1",
                "parameters_json": json.dumps(["x"]), "category": "ssrf", "checked": 0})
    db["attack_vectors"].insert(row, pk="id", replace=True)

    ai = FakeAI(builder=lambda params: [
        {"vuln_class": "SSRF", "parameter": "x", "payload": "http://169.254.169.254/",
         "proof_type": "status", "proof_value": "200", "why": "metadata"}])
    findings = asyncio.run(run_explore(target_id, config.db_path(), ai,
                                       evidence_dir=config.evidence_dir(), vector_id=vid))
    assert findings == []
    assert ai.plan_calls == 0, "planning should not run after the baseline is blocked"
    log = _requests_log()
    assert "169.254.169.254" in log and '"blocked"' in log


def test_dry_run_sends_nothing_and_asks_the_model_nothing(hunted):
    _, target_id = _setup(hunted)
    guard.configure(dry_run=True, policy=None)
    before = _requests_log()
    ai = FakeAI()
    findings = asyncio.run(run_explore(target_id, config.db_path(), ai, evidence_dir=config.evidence_dir()))
    assert findings == []
    assert ai.plan_calls == 0 and ai.triage_calls == 0
    assert _requests_log() == before, "dry-run sent a request"
    guard.configure(dry_run=False, policy=None)


# ---------------------------------------------------------------------------
# v1.5: when a committed plan exists, explore drives from its ready frontier.
# The guard, the denylist and the caps are unchanged — only the order of work is.
# ---------------------------------------------------------------------------

def _vector_on(db, target_id, path):
    """The mapped vector whose URL contains `path` (e.g. '/greet'), with its parameters."""
    from mewtwo.storage.surface import SurfaceRepository
    for v in SurfaceRepository(db).for_target(target_id):
        if path in v["url"] and v.get("parameters"):
            return v
    raise AssertionError(f"no mapped vector on {path!r} with parameters")


def test_explore_drives_from_a_committed_plan(hunted):
    from mewtwo.storage.plan import PlanRepository
    from mewtwo.modules.plan.objective import Objective

    db, target_id = _setup(hunted)
    greet = _vector_on(db, target_id, "/greet")   # the SSTI-prone endpoint
    PlanRepository(db).upsert(Objective(
        target_id=target_id, vector_id=greet["id"], bug_class="SSTI",
        title="probe greet for template injection", priority=1,
        confirms_signal=["ssti_confirmed"]))

    findings = asyncio.run(run_explore(target_id, config.db_path(), FakeAI(),
                                       evidence_dir=config.evidence_dir()))
    assert any("/greet" in f.url for f in findings), "plan-driven explore should test the planned vector"

    obj = PlanRepository(db).for_target(target_id)[0]
    assert obj.status == "passed" and obj.outcome == "finding"
    assert "ssti_confirmed" in obj.signals, "a finding should confirm the objective's signal"


def test_plan_objective_blocked_by_scope_guard_is_never_a_finding(hunted):
    from mewtwo.storage.plan import PlanRepository
    from mewtwo.modules.plan.objective import Objective

    db, target_id = _setup(hunted)
    vid = "aiplan-oos"
    row = dict(next(db["attack_vectors"].rows))
    row.update({"id": vid, "url": "http://169.254.169.254/latest?x=1",
                "parameters_json": json.dumps(["x"]), "category": "ssrf", "checked": 0})
    db["attack_vectors"].insert(row, pk="id", replace=True)
    PlanRepository(db).upsert(Objective(
        target_id=target_id, vector_id=vid, bug_class="SSRF",
        title="reach cloud metadata", priority=1))

    ai = FakeAI()
    findings = asyncio.run(run_explore(target_id, config.db_path(), ai,
                                       evidence_dir=config.evidence_dir()))
    assert findings == []
    assert ai.plan_calls == 0, "planning should not run once the baseline is blocked"

    obj = next(o for o in PlanRepository(db).for_target(target_id) if o.vector_id == vid)
    assert obj.status == "blocked" and obj.outcome == "blocked"   # a scope block is never a finding
    log = _requests_log()
    assert "169.254.169.254" in log and '"blocked"' in log

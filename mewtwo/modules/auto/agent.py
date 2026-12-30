"""The autonomous agent.

It plans and drives Mewtwo's *own* phases (recon → surface → authz → hunt → report). It never gets a raw shell and
never builds its own HTTP client: every request still goes through `mewtwo.guard`, so out-of-scope rules, the program
rate limit and the request log all still apply. Three levels bound how far it may go, a budget bounds how much, and it
stops at a checkpoint before anything that changes state. It ends with ranked chains and draft findings — never a
submission.

No AI key? The planner is rule-based, so the agent still runs: you lose the AI's narration/re-ranking, nothing else.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

from ... import config
from ...db import get_db
from ..graph import build as gb


class Level(IntEnum):
    OBSERVE = 0   # no traffic at all: plan and read only
    SAFE = 1      # GET-only requests through the guard (recon, surface, authz replay, reproduce)
    ACTIVE = 2    # payload checks too; new check classes and any write method need approval

    @classmethod
    def parse(cls, name: str) -> Level:
        return {"observe": cls.OBSERVE, "safe": cls.SAFE, "active": cls.ACTIVE}[name.lower()]


# Trial defaults: a first run should be cheap and finish fast. Override on the CLI.
TRIAL = {"max_requests": 60, "max_seconds": 180, "max_actions": 12}


@dataclass
class Budget:
    max_requests: int = TRIAL["max_requests"]
    max_seconds: int = TRIAL["max_seconds"]
    max_actions: int = TRIAL["max_actions"]
    started: float = field(default_factory=time.monotonic)
    actions_done: int = 0
    requests_at_start: int = 0

    def seconds_left(self) -> float:
        return self.max_seconds - (time.monotonic() - self.started)

    def exhausted(self, requests_now: int) -> str | None:
        if self.actions_done >= self.max_actions:
            return f"action budget reached ({self.max_actions})"
        if self.seconds_left() <= 0:
            return f"time budget reached ({self.max_seconds}s)"
        if requests_now - self.requests_at_start >= self.max_requests:
            return f"request budget reached ({self.max_requests})"
        return None


@dataclass
class Action:
    phase: str
    title: str
    why: str
    level: Level           # lowest level at which this action is allowed to RUN
    writes: bool           # does it send traffic to the target?
    run: Callable[[], dict] | None = None   # None for observe-only / fallback plan entries


# ---------------------------------------------------------------------------
# State: what do we already know about this target?
# ---------------------------------------------------------------------------

def _count(db, table: str, target_id: str, where: str = "") -> int:
    if table not in db.table_names():
        return 0
    clause = "target_id = ?" + (f" AND {where}" if where else "")
    return db[table].count_where(clause, [target_id])


def _requests_logged(ws: Path | None) -> int:
    """Lines in the guard's request log = requests actually attempted (sent, blocked or dry-run)."""
    if not ws:
        return 0
    f = ws / "requests.jsonl"
    if not f.exists():
        return 0
    with f.open("rb") as fh:
        return sum(1 for _ in fh)


# ---------------------------------------------------------------------------
# Planner (rule-based; AI only re-orders/narrates on top, optionally)
# ---------------------------------------------------------------------------

def plan(db, target: dict, level: Level) -> list[Action]:
    """Decide the next phases from what is missing, newest-value first. Pure: builds no network calls itself."""
    tid = target["id"]
    ws = config.active_workspace()
    dbp = config.db_path(ws)
    has_domain = bool(target.get("root_domain"))
    n_traffic = _count(db, "traffic", tid, "source != 'authz-replay'")
    n_vectors = _count(db, "attack_vectors", tid)
    n_authz_sess = _count(db, "authz_sessions", tid)
    n_authz_res = _count(db, "authz_results", tid)
    n_plan = _count(db, "objectives", tid)
    actions: list[Action] = []

    def recon():
        from ...models.target import Target
        from ..recon.runner import run_full_recon
        from ..recon.snapshots import take

        scope = [r["pattern"] for r in db["scope"].rows_where(
            "target_id = ? AND scope_type = 'in_scope'", [tid])]
        t = Target(id=tid, name=target["name"], slug=target["slug"], platform=target.get("platform", ""))
        # SAFE: passive + GET crawl only (no active port scan); ACTIVE: full.
        summary = asyncio.run(run_full_recon(target=t, db_path=dbp, scope_patterns=scope,
                                             passive_only=(level < Level.ACTIVE), use_ai=False,
                                             domain=target.get("root_domain")))
        take(get_db(dbp), tid, "auto recon")
        return summary

    def surface():
        from ..surface.mapper import run_surface_map

        v = asyncio.run(run_surface_map(target_id=tid, db_path=dbp, use_ai=False))
        return {"vectors": len(v)}

    def authz():
        from ..authz.matrix import run_matrix

        # unsafe_methods stays False: the agent never replays POST/PUT/DELETE on its own.
        return asyncio.run(run_matrix(get_db(dbp), tid, None, False, 500))

    def plan_campaign():
        from ..ai.client import AIClient
        from ..plan.planner import run_plan

        objs = run_plan(tid, dbp, AIClient())
        return {"objectives": len(objs)}

    def hunt():
        from ..hunt.runner import run_hunt

        f = asyncio.run(run_hunt(target_id=tid, db_path=dbp, evidence_dir=config.evidence_dir(ws),
                                 use_ai=False))
        return {"findings": len(f)}

    if has_domain and n_traffic == 0 and _count(db, "subdomains", tid) == 0:
        actions.append(Action("recon", "Enumerate attack surface",
                              "no recon data yet for this target", Level.SAFE, True, recon))
    if (n_traffic or _count(db, "urls", tid)) and n_vectors == 0:
        actions.append(Action("surface", "Map attack vectors from recon",
                              "endpoints exist but no attack vectors mapped", Level.SAFE, False, surface))
    if n_traffic and n_authz_sess and n_authz_res == 0:
        actions.append(Action("authz", "Replay traffic as every test identity",
                              f"{n_authz_sess} identity set(s), access-control bugs pay best", Level.SAFE, True, authz))
    # Read-only planning layer (Decepticon's Plan mode): order the vectors before hunting them. It
    # sends no traffic (writes=False), so it is the analogue of Plan mode; it needs the AI, so it is
    # only offered when a key is set. Level.SAFE: a plain observe run stays AI-free and silent.
    if config.anthropic_api_key() and n_vectors and n_plan == 0:
        actions.append(Action("plan", "Sequence vectors into an ordered PoC plan",
                              "a plan orders hunt explore by impact and dependency",
                              Level.SAFE, False, plan_campaign))
    if n_vectors:
        actions.append(Action("hunt", "Run context-aware checks on unchecked vectors",
                              f"{n_vectors} vector(s) mapped", Level.ACTIVE, True, hunt))

    return actions


# ---------------------------------------------------------------------------
# Agent loop
# ---------------------------------------------------------------------------

@dataclass
class Step:
    action: Action
    status: str          # done / skipped / blocked / budget
    result: dict | None = None
    note: str = ""


class Agent:
    def __init__(self, db, target: dict, level: Level, budget: Budget,
                 confirm: Callable[[Action], bool], emit: Callable[[str], None]):
        self.db, self.target, self.level, self.budget = db, target, level, budget
        self.confirm, self.emit = confirm, emit
        self.ws = config.active_workspace()

    def run(self) -> list[Step]:
        """Re-plan after every phase: as recon/surface add data, new phases become worth doing. Each phase runs
        at most once (tracked in `done`), so the loop always terminates. The final chain read is not a phase."""
        self.budget.requests_at_start = _requests_logged(self.ws)
        steps: list[Step] = []
        done: set[str] = set()

        while True:
            nxt = next((a for a in plan(self.db, self.target, self.level) if a.phase not in done), None)
            if nxt is None:
                break
            done.add(nxt.phase)

            if nxt.level > self.level:
                steps.append(Step(nxt, "skipped", note=f"needs --level {nxt.level.name.lower()}"))
                self.emit(f"↷ skip {nxt.phase}: needs level {nxt.level.name.lower()}")
                continue

            over = self.budget.exhausted(_requests_logged(self.ws))
            if over:
                steps.append(Step(nxt, "budget", note=over))
                self.emit(f"■ stopping: {over}")
                break

            if nxt.writes and not self.confirm(nxt):
                steps.append(Step(nxt, "skipped", note="you declined"))
                self.emit(f"↷ skip {nxt.phase}: declined")
                continue

            self.emit(f"▶ {nxt.phase}: {nxt.title}")
            try:
                result = nxt.run()
                self.budget.actions_done += 1
                steps.append(Step(nxt, "done", result))
                self.emit(f"  ✓ {nxt.phase}: {self._summary(result)}")
            except Exception as e:  # one phase failing never kills the run
                steps.append(Step(nxt, "blocked", note=f"{type(e).__name__}: {e}"))
                self.emit(f"  ✗ {nxt.phase}: {type(e).__name__}: {e}")

        chains = self._chains()
        steps.append(Step(Action("graph", "Rank attack chains from everything known",
                                 "the graph is the real output", Level.OBSERVE, False, None),
                          "done", {"chains": chains}))
        return steps

    def _chains(self) -> list[dict]:
        g = gb.build(get_db(config.db_path(self.ws)), self.target["id"])
        return gb.chains(g)

    @staticmethod
    def _summary(result: dict) -> str:
        if not result:
            return "done"
        return ", ".join(f"{k} {v}" for k, v in result.items() if isinstance(v, (int, float)))[:120] or "done"

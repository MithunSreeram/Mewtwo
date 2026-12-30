"""Persistence for the plan layer — the objective graph, built from the DB, never stale.

Decepticon keeps its OPPLAN in LangGraph state; Mewtwo's single source of truth is the workspace DB,
so objectives live in a table here, like every other module."""

from __future__ import annotations

import json

from ..modules.plan.objective import Objective
from .base import BaseRepository


class PlanRepository(BaseRepository):
    table_name = "objectives"

    def upsert(self, objective: Objective) -> None:
        self.db["objectives"].upsert({
            "id": objective.id,
            "target_id": objective.target_id,
            "vector_id": objective.vector_id,
            "bug_class": objective.bug_class,
            "title": objective.title,
            "rationale": objective.rationale,
            "priority": objective.priority,
            "blocked_by_json": json.dumps(objective.blocked_by),
            "requires_signal_json": json.dumps(objective.requires_signal),
            "confirms_signal_json": json.dumps(objective.confirms_signal),
            "acceptance": objective.acceptance,
            "status": objective.status,
            "outcome": objective.outcome,
            "signals_json": json.dumps(objective.signals),
        }, pk="id")

    def for_target(self, target_id: str) -> list[Objective]:
        rows = self.db["objectives"].rows_where("target_id = ?", [target_id])
        return [self._to_objective(dict(r)) for r in rows]

    def replace_for_target(self, target_id: str, objectives: list[Objective]) -> None:
        """Whole-graph commit. A replan keeps objectives that are already passed or in-progress and
        rewrites the rest, mirroring OPPLAN's rule that a replan never silently touches active or
        completed work."""
        keep = {o.id: o for o in self.for_target(target_id)
                if o.status in ("passed", "in-progress")}
        self.db["objectives"].delete_where("target_id = ?", [target_id])
        for o in objectives:
            self.upsert(keep.get(o.id, o))
        for o in keep.values():
            if o.id not in {x.id for x in objectives}:
                self.upsert(o)

    def _to_objective(self, row: dict) -> Objective:
        return Objective(
            id=row["id"],
            target_id=row["target_id"],
            vector_id=row["vector_id"],
            bug_class=row.get("bug_class") or "",
            title=row.get("title") or "",
            rationale=row.get("rationale") or "",
            priority=int(row.get("priority") or 3),
            blocked_by=json.loads(row.get("blocked_by_json") or "[]"),
            requires_signal=json.loads(row.get("requires_signal_json") or "[]"),
            confirms_signal=json.loads(row.get("confirms_signal_json") or "[]"),
            acceptance=row.get("acceptance") or "",
            status=row.get("status") or "pending",
            outcome=row.get("outcome") or "",
            signals=json.loads(row.get("signals_json") or "[]"),
        )

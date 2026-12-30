"""Build the objective graph for one target.

Gathers the mapped attack vectors (and, as a cheap input signal, the post-hoc chain hypotheses from
``graph/build.py``), asks the judgment-tier model to sequence them, validates the result as a DAG,
and persists it. Sends no traffic: ``graph.build`` and ``chains`` read the DB only, and the model
call is pure reasoning.
"""

from __future__ import annotations

from pathlib import Path

from ...db import get_db
from ...storage.plan import PlanRepository
from ...storage.surface import SurfaceRepository
from .graph import validate
from .objective import Objective


def _chain_hints(db, target_id: str) -> list[dict]:
    """The attack-chain candidates Mewtwo already derives from the graph, as a planning hint. Never
    fatal: if the graph can't be built, the planner just works from the vectors."""
    try:
        from ..graph import build as gb
        return gb.chains(gb.build(db, target_id))
    except Exception:
        return []


def _tech_stack(db, target_id: str) -> list[str]:
    try:
        from ...storage.recon import ReconRepository
        return [t["name"] for t in ReconRepository(db).techs_for(target_id)]
    except Exception:
        return []


def run_plan(target_id: str, db_path: Path, ai, max_objectives: int = 20,
             replan: bool = False) -> list[Objective]:
    """Plan (or replan) the objective graph for ``target_id``. Returns the committed objectives.

    Raises ``PlanValidationError`` if the model returns a graph that is not safe or not coherent
    (an unknown vector id, a cycle, a dangling dependency); nothing is persisted in that case."""
    db = get_db(db_path)
    surf = SurfaceRepository(db)
    repo = PlanRepository(db)

    vectors = surf.for_target(target_id)
    known_ids = {v["id"] for v in vectors}
    if not vectors:
        return []

    raw = ai.plan_campaign(
        vectors=vectors,
        chain_hints=_chain_hints(db, target_id),
        tech_stack=_tech_stack(db, target_id),
        max_objectives=max_objectives,
        db_path=db_path,
    )

    objectives: list[Objective] = []
    for item in raw[:max_objectives]:
        vector_id = _resolve_vector_id(str(item.get("vector_id") or ""), known_ids)
        if not vector_id:
            # The model named a vector that does not exist: drop the objective rather than ever
            # letting an unresolved reference reach the guard. The DAG check below would reject it
            # anyway; dropping keeps the rest of a good plan.
            continue
        objectives.append(Objective(
            id=str(item.get("id") or "").strip() or _auto_id(objectives),
            target_id=target_id,
            vector_id=vector_id,
            bug_class=str(item.get("bug_class") or "").strip() or "unknown",
            title=str(item.get("title") or "").strip() or "Untitled objective",
            rationale=str(item.get("rationale") or ""),
            priority=_int(item.get("priority"), 3),
            blocked_by=[str(x) for x in (item.get("blocked_by") or [])],
            requires_signal=[str(x) for x in (item.get("requires_signal") or [])],
            confirms_signal=[str(x) for x in (item.get("confirms_signal") or [])],
            acceptance=str(item.get("acceptance") or ""),
        ))

    # Drop blocked_by edges pointing at objectives we dropped, so a good plan is not rejected
    # for a dangling reference to a culled objective.
    live = {o.id for o in objectives}
    for o in objectives:
        o.blocked_by = [d for d in o.blocked_by if d in live]

    validate(objectives, known_ids)   # raises on cycles / unknown vector ids / self-edges
    repo.replace_for_target(target_id, objectives)
    return repo.for_target(target_id)


def _resolve_vector_id(raw: str, known_ids: set[str]) -> str | None:
    """Accept an exact id, or a unique id-prefix (the model is often given short ids)."""
    if raw in known_ids:
        return raw
    matches = [vid for vid in known_ids if vid.startswith(raw)] if raw else []
    return matches[0] if len(matches) == 1 else None


def _auto_id(existing: list[Objective]) -> str:
    return f"o{len(existing) + 1}"


def _int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

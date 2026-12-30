"""The plan graph: validate a committed objective set as a DAG, and expose the ready frontier.

Directly borrows Decepticon's OPPLAN contract, shrunk to two edge types:
  - ``blocked_by``:       every listed predecessor objective must have passed.
  - ``requires_signal``:  every named signal must have been confirmed by a prior finding.

The frontier is the set of pending objectives that satisfy both, in priority order. Nothing here
sends traffic or grants scope — it only decides *order*. Permission is the scope guard's, re-checked
at execution (``hunt/explore.py``).
"""

from __future__ import annotations

from .objective import Objective


class PlanValidationError(ValueError):
    """A committed objective set that is not a valid plan graph."""


def validate(objectives: list[Objective], known_vector_ids: set[str]) -> None:
    """Reject a plan graph that is not safe or not coherent. Raises ``PlanValidationError``.

    The load-bearing check is the first one: every objective must name a known ``vector_id`` and
    carry no URL of its own (the Pydantic model forbids extra fields, so a URL cannot even be set).
    That is what keeps "the plan proposes order; the guard decides permission" true in code."""
    ids = [o.id for o in objectives]
    seen: set[str] = set()
    for oid in ids:
        if oid in seen:
            raise PlanValidationError(f"duplicate objective id: {oid}")
        seen.add(oid)

    id_set = set(ids)
    for o in objectives:
        # Safety assertion — enforced, not just documented.
        if not o.vector_id:
            raise PlanValidationError(f"objective {o.id} has no vector_id")
        if o.vector_id not in known_vector_ids:
            raise PlanValidationError(
                f"objective {o.id} references unknown vector_id {o.vector_id!r}")
        if o.id in o.blocked_by:
            raise PlanValidationError(f"objective {o.id} is blocked by itself")
        for dep in o.blocked_by:
            if dep not in id_set:
                raise PlanValidationError(
                    f"objective {o.id} is blocked by unknown objective {dep!r}")

    _reject_cycles(objectives)


def _reject_cycles(objectives: list[Objective]) -> None:
    """Depth-first cycle check over the ``blocked_by`` edges."""
    deps = {o.id: list(o.blocked_by) for o in objectives}
    WHITE, GREY, BLACK = 0, 1, 2
    colour = {oid: WHITE for oid in deps}

    def visit(oid: str, stack: list[str]) -> None:
        colour[oid] = GREY
        for dep in deps.get(oid, ()):
            if colour[dep] == GREY:
                cycle = " -> ".join(stack[stack.index(dep):] + [dep])
                raise PlanValidationError(f"objectives form a cycle: {cycle}")
            if colour[dep] == WHITE:
                visit(dep, stack + [dep])
        colour[oid] = BLACK

    for oid in deps:
        if colour[oid] == WHITE:
            visit(oid, [oid])


def confirmed_signals(objectives: list[Objective]) -> set[str]:
    """Signals a prior objective has actually confirmed — only objectives that found something.

    A completed-but-empty objective (``no-finding``) unblocks its ``blocked_by`` dependents, but it
    did not prove its signal, so a dependent that ``requires_signal`` stays gated. This is
    Decepticon's facts-feed-dependents loop: status is not result."""
    out: set[str] = set()
    for o in objectives:
        if o.outcome == "finding":
            out.update(o.confirms_signal)
            out.update(o.signals)
    return out


def ready_frontier(objectives: list[Objective]) -> list[Objective]:
    """Pending objectives whose ``blocked_by`` have all passed and whose ``requires_signal`` are all
    confirmed, in priority order (lowest integer first, then by title for a stable order)."""
    passed = {o.id for o in objectives if o.status == "passed"}
    signals = confirmed_signals(objectives)
    ready = [
        o for o in objectives
        if o.status == "pending"
        and all(dep in passed for dep in o.blocked_by)
        and all(sig in signals for sig in o.requires_signal)
    ]
    ready.sort(key=lambda o: (o.priority, o.title))
    return ready

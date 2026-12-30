"""The OPPLAN objective, shrunk to one web target.

A node in the plan graph. It names an existing ``AttackVector`` (never a URL or host), the bug class
to probe, and its prerequisites. OPSEC level, C2 tier and MITRE fields from Decepticon's full OPPLAN
are deliberately absent: they are for autonomous network engagements, not authorized web bounty work.

``extra="forbid"`` is a safety line, not a style choice: it means a planner can never smuggle a
``url`` or ``host`` field onto an objective. The vector id is the only target reference, so Mewtwo
always builds the URL itself and the scope guard always sees the vector's own origin.
"""

from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Status = Literal["pending", "in-progress", "passed", "blocked", "out-of-scope"]
Outcome = Literal["", "finding", "no-finding", "blocked"]


class Objective(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    target_id: str
    vector_id: str
    bug_class: str
    title: str
    rationale: str = ""
    priority: int = 3            # 1 = test first; lower runs earlier on the frontier
    blocked_by: list[str] = Field(default_factory=list)       # objective ids that must pass first
    requires_signal: list[str] = Field(default_factory=list)  # signals a prior objective must confirm
    confirms_signal: list[str] = Field(default_factory=list)  # signals this objective confirms on a find
    acceptance: str = ""         # the observable proof that settles it
    status: Status = "pending"
    outcome: Outcome = ""
    signals: list[str] = Field(default_factory=list)          # signals confirmed at run time

"""Clustering seam for the scan report.

A scan ends in *one* shareable write-up, where each section is a unique bug rather than one raw finding
row. Grouping is delegated to the findings dedup/triage module (``mewtwo/modules/findings/triage.py``):
its ``cluster_findings`` folds near-duplicate findings — the same bug across templated or sibling
endpoints (``/users/1/profile``, ``/users/2/profile``), paginated URLs or query-value variants — into one
cluster, and ranks the clusters by impact. The report presents those clusters, in that order.

This module only adapts the triage clusters into the report's view and picks, within each cluster, the
member that makes the best write-up (one with a replayable request, so the curl PoC works). It never
writes to the database and makes no scope or submission decision. If the triage module is somehow
unavailable, it falls back to one cluster per finding so a report is still produced.
"""

from __future__ import annotations

from dataclasses import dataclass

from ...models.finding import Finding

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


@dataclass
class FindingCluster:
    """One unique bug: a representative finding plus every finding that is the same issue."""

    key: str
    primary: Finding
    members: list[Finding]
    source: str = "triage"         # "triage" (from the triage module) or "solo" (import-failure fallback)
    rank: float | None = None      # position in the triage module's impact order; lower sorts first
    confidence: str = ""

    @property
    def severity(self) -> str:
        """The most severe severity across the cluster's members."""
        return min(
            (m.severity.value for m in self.members),
            key=lambda s: _SEVERITY_ORDER.get(s, 9),
            default="informational",
        )

    @property
    def locations(self) -> list[tuple[str, str]]:
        """Every (url, parameter) the bug was seen at, in first-seen order, de-duplicated."""
        seen: list[tuple[str, str]] = []
        for m in self.members:
            loc = (m.url, m.parameter or "")
            if loc not in seen:
                seen.append(loc)
        return seen

    @property
    def sort_key(self) -> tuple:
        rank = self.rank if self.rank is not None else float(_SEVERITY_ORDER.get(self.severity, 9))
        return (rank, _SEVERITY_ORDER.get(self.severity, 9), -len(self.members))


def _has_request_evidence(f: Finding) -> bool:
    return any(e.kind == "request" and e.content.strip() for e in f.evidence)


def _pick_primary(members: list[Finding]) -> Finding:
    """The member that makes the best write-up: one with a replayable request, then most severe,
    then one that already has a CVSS score and an impact paragraph."""
    return sorted(
        members,
        key=lambda f: (
            0 if _has_request_evidence(f) else 1,
            _SEVERITY_ORDER.get(f.severity.value, 9),
            0 if (f.cvss and f.cvss.score) else 1,
            0 if f.impact.strip() else 1,
        ),
    )[0]


def load_clusters(db, findings: list[Finding]) -> list[FindingCluster]:
    """Group ``findings`` into impact-ordered clusters using the findings triage module.

    ``db`` is accepted for API symmetry with the other builders and for a future triage layer that
    persists clusters; the grouping itself is deterministic and needs only the findings.
    """
    if not findings:
        return []

    by_id = {f.id: f for f in findings}

    try:
        from ...modules.findings.triage import cluster_findings
    except Exception:
        # Triage module unavailable: one cluster per finding (never over-merge distinct bugs).
        order = sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.severity.value, 9))
        return [FindingCluster(key=f.id, primary=f, members=[f], source="solo", rank=float(i))
                for i, f in enumerate(order)]

    clusters: list[FindingCluster] = []
    for i, tc in enumerate(cluster_findings(findings)):
        members = [by_id[mid] for mid in tc.member_ids if mid in by_id]
        if not members:
            continue
        clusters.append(FindingCluster(
            key=tc.key,
            primary=_pick_primary(members),
            members=members,
            source="triage",
            rank=float(i),            # cluster_findings already returns highest-impact first
        ))

    clusters.sort(key=lambda c: c.sort_key)
    return clusters

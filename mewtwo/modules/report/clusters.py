"""Clustering + triage seam for the scan report.

A scan ends in *one* shareable write-up, where each section is a unique bug rather than one
raw finding row. This module turns the flat list of findings into ordered clusters.

Where the clusters come from (first source that is present wins), so the report slots onto the
findings dedup/triage module the moment that module lands, and still works on its own until then:

  1. a ``finding_clusters`` table (written by ``mewtwo findings triage``). Columns read:
         cluster_id   TEXT               groups findings that are the same bug
         finding_id   TEXT
         is_primary   INTEGER  optional  1 marks the representative finding
         rank         REAL     optional  triage order, lower sorts first
         confidence   TEXT     optional  high | medium | low
  2. a ``cluster_id`` column on the ``findings`` table (with optional ``triage_rank`` and
     ``triage_confidence`` columns), for a triage module that writes onto the rows directly.
  3. fallback — no triage output yet: group confirmed findings by (vuln_class, host) so
     the same bug across several endpoints reads as one section. Purely presentational;
     a real cluster_id from (1) or (2) overrides it once the triage module is merged.

Only the storage's own signature de-dup (class + url + parameter, in FindingRepository) runs
before this; this module never writes to the database and decides nothing about scope or sending.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from ...models.finding import Finding

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


@dataclass
class FindingCluster:
    """One unique bug: a representative finding plus every finding that is the same issue."""

    key: str
    primary: Finding
    members: list[Finding]
    source: str = "signature"      # "triage" (from the triage module) or "signature" (fallback)
    rank: float | None = None      # triage order when the triage module provides it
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
        # Triage rank first when present; then severity; then the bug seen in more places.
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


def _triage_map(db) -> dict[str, dict] | None:
    """finding_id -> {cluster_id, is_primary, rank, confidence} from the triage module, or None.

    Tolerates missing optional columns, so a minimal triage table (cluster_id + finding_id) works.
    """
    tables = set(db.table_names())

    def opt(row, col, cols, default=None):
        return row.get(col) if col in cols else default

    if "finding_clusters" in tables:
        cols = set(db["finding_clusters"].columns_dict)
        if {"cluster_id", "finding_id"} <= cols:
            out: dict[str, dict] = {}
            for r in db["finding_clusters"].rows:
                out[r["finding_id"]] = {
                    "cluster_id": r.get("cluster_id"),
                    "is_primary": bool(opt(r, "is_primary", cols)),
                    "rank": opt(r, "rank", cols),
                    "confidence": opt(r, "confidence", cols, "") or "",
                }
            if out:
                return out

    if "findings" in tables and "cluster_id" in set(db["findings"].columns_dict):
        cols = set(db["findings"].columns_dict)
        out = {}
        for r in db["findings"].rows:
            cid = r.get("cluster_id")
            if not cid:
                continue
            out[r["id"]] = {
                "cluster_id": cid,
                "is_primary": False,
                "rank": opt(r, "triage_rank", cols),
                "confidence": opt(r, "triage_confidence", cols, "") or "",
            }
        if out:
            return out

    return None


def load_clusters(db, findings: list[Finding]) -> list[FindingCluster]:
    """Group ``findings`` into ordered clusters, consuming the triage module's output if present."""
    if not findings:
        return []

    by_id = {f.id: f for f in findings}
    triage = _triage_map(db)
    groups: dict[str, list[Finding]] = {}
    meta: dict[str, dict] = {}

    if triage:
        for fid, f in by_id.items():
            row = triage.get(fid)
            cid = (row or {}).get("cluster_id") or f"solo:{fid}"
            groups.setdefault(cid, []).append(f)
            if row:
                m = meta.setdefault(cid, {"primary": None, "rank": None, "confidence": ""})
                if row.get("is_primary"):
                    m["primary"] = fid
                if row.get("rank") is not None:
                    m["rank"] = row["rank"] if m["rank"] is None else min(m["rank"], row["rank"])
                if row.get("confidence"):
                    m["confidence"] = row["confidence"]
        source = "triage"
    else:
        for f in findings:
            host = urlparse(f.url).netloc or f.url
            groups.setdefault(f"{f.vuln_class.lower()}@{host}", []).append(f)
        source = "signature"

    clusters: list[FindingCluster] = []
    for cid, members in groups.items():
        members.sort(key=lambda m: _SEVERITY_ORDER.get(m.severity.value, 9))
        m = meta.get(cid, {})
        primary = by_id.get(m.get("primary")) or _pick_primary(members)
        clusters.append(FindingCluster(
            key=cid, primary=primary, members=members, source=source,
            rank=m.get("rank"), confidence=m.get("confidence", ""),
        ))

    clusters.sort(key=lambda c: c.sort_key)
    return clusters

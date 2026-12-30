"""Findings dedup and triage — collapse near-duplicate findings into impact-ranked clusters.

The exact-signature dedup in ``FindingRepository.upsert`` already stops *identical* findings (same
``vuln_class`` + ``url`` + ``parameter``) from piling up when a hunt is re-run. This layer goes one step
further: it folds *near*-duplicates — the same bug reappearing across templated or sibling endpoints such
as ``/users/1/profile`` and ``/users/2/profile``, or the same injected parameter across paginated URLs —
into a single cluster, then ranks the clusters by impact so the noise is cut before anything reaches a
report.

Clustering is deterministic: no AI and no network. Two findings land in the same cluster when they share a
vuln class, a host, a normalized URL template, and the injected parameter. The templating only collapses
segments that are plainly volatile ids (all-digit, UUID, long hex, long mixed token) and query *values*,
so genuinely distinct endpoints stay apart while the id-only variants fold together. Under-clustering (two
real bugs kept separate) is cheap; over-clustering (two real bugs merged, so one is lost) is not, so the
key stays conservative.

Everything here works on plain finding dicts (what ``FindingRepository.for_target`` returns) or on
``Finding`` models, and nothing in this module mutates the database — the caller decides whether to apply a
plan.
"""

from __future__ import annotations

import json
import math
import re
from collections import OrderedDict
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, Field

from ...models.finding import Finding

# ---------------------------------------------------------------------------
# URL templating — fold volatile id-like segments and query values
# ---------------------------------------------------------------------------

_UUID = re.compile(r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_HEXISH = re.compile(r"\A[0-9a-fA-F]{16,}\Z")
_LONG_TOKEN = re.compile(r"\A[A-Za-z0-9_-]{24,}\Z")  # base64url-ish ids, hashes, opaque tokens
_HAS_DIGIT = re.compile(r"\d")


def _template_segment(seg: str) -> str:
    """Replace a single path segment with a placeholder when it reads as a volatile id.

    Conservative on purpose: a plain word, a version like ``v2`` or a slug like ``report-2024`` is kept, so
    distinct endpoints are not merged. Only unmistakable ids collapse."""
    if not seg:
        return seg
    if seg.isdigit():
        return "{id}"
    if _UUID.match(seg):
        return "{uuid}"
    if _HEXISH.match(seg):
        return "{hex}"
    # A long opaque token only counts if it mixes letters and digits, so a long lowercase word
    # (e.g. a real route name) is never templated.
    if _LONG_TOKEN.match(seg) and _HAS_DIGIT.search(seg) and re.search(r"[A-Za-z]", seg):
        return "{token}"
    return seg


def url_template(url: str) -> str:
    """Normalize a URL to a template: host + id-folded path + the *sorted set of query keys* (values dropped).

    ``https://api.x/users/42/orders?id=9&sort=asc`` → ``https://api.x/users/{id}/orders?id&sort``. Hosts and
    ports are kept distinct, so two subdomains never merge by accident."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    if parts.port:
        host = f"{host}:{parts.port}"
    path = "/".join(_template_segment(s) for s in parts.path.split("/"))
    keys = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = ("?" + "&".join(keys)) if keys else ""
    return f"{scheme}://{host}{path}{query}"


# ---------------------------------------------------------------------------
# Impact weighting
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
_SEVERITY_WEIGHT = {"critical": 100, "high": 70, "medium": 40, "low": 15, "informational": 5}

# A finding a human has advanced outranks an unverified draft of equal severity; one a human set aside
# (duplicate / informative / closed) is pushed down so it never leads the triage list.
_STATUS_RANK = {"accepted": 5, "reported": 4, "confirmed": 3, "draft": 2,
                "informative": 1, "duplicate": 0, "closed": 0}
_STATUS_WEIGHT = {"accepted": 30, "reported": 25, "confirmed": 20, "draft": 0,
                  "informative": -40, "duplicate": -60, "closed": -60}


def _as_dict(finding: Any) -> dict:
    if isinstance(finding, Finding):
        return finding.model_dump(mode="json")
    return dict(finding)


def _sev(f: Mapping) -> str:
    s = f.get("severity") or "informational"
    return getattr(s, "value", s)


def _status(f: Mapping) -> str:
    s = f.get("status") or "draft"
    return getattr(s, "value", s)


def _cvss_score(f: Mapping) -> float:
    raw = f.get("cvss") if f.get("cvss") is not None else f.get("cvss_json")
    if raw is None or raw == "null":
        return 0.0
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            return 0.0
    if isinstance(raw, Mapping):
        try:
            return float(raw.get("score") or 0.0)
        except (TypeError, ValueError):
            return 0.0
    return 0.0


def cluster_key(finding: Any) -> tuple[str, str, str]:
    """The signature two findings must share to be treated as the same near-duplicate bug."""
    f = _as_dict(finding)
    return (
        (f.get("vuln_class") or "").strip().lower(),
        url_template(f.get("url") or ""),
        (f.get("parameter") or "").strip().lower(),
    )


# ---------------------------------------------------------------------------
# Cluster model and ranking
# ---------------------------------------------------------------------------


class FindingCluster(BaseModel):
    """A derived, non-persisted view: one real bug and the near-duplicate findings that restate it."""

    key: str
    vuln_class: str
    url_template: str
    parameter: str
    representative_id: str
    title: str
    max_severity: str
    status: str                       # best (most-advanced) status among members
    impact_score: float
    size: int
    member_ids: list[str] = Field(default_factory=list)
    duplicate_ids: list[str] = Field(default_factory=list)   # members other than the representative
    urls: list[str] = Field(default_factory=list)


def _rep_sort_key(f: Mapping) -> tuple:
    # Best representative: most-advanced status, then highest severity, then highest CVSS, then the
    # earliest discovered (the original, not a retry), then a stable id tie-break.
    return (
        _STATUS_RANK.get(_status(f), 2),
        _SEVERITY_RANK.get(_sev(f), 0),
        _cvss_score(f),
        _neg_time(f.get("discovered_at")),
        _neg_str(str(f.get("id") or "")),
    )


def _neg_time(value: Any) -> float:
    """Earlier timestamps sort higher (we want the earliest discovered as representative)."""
    if not value:
        return 0.0
    try:
        from datetime import datetime

        return -datetime.fromisoformat(str(value)).timestamp()
    except (ValueError, TypeError):
        return 0.0


def _neg_str(value: str) -> tuple:
    # Smaller id wins the final tie-break; invert each code point so "max" picks the smallest string.
    return tuple(-ord(c) for c in value)


def _impact(rep_sev: str, best_status_weight: int, breadth: int) -> float:
    sev_weight = _SEVERITY_WEIGHT.get(rep_sev, 5)
    # Breadth (distinct affected endpoints) adds a small, capped bonus so a bug seen across many
    # endpoints edges ahead of the same bug seen once — but never enough to jump a severity tier.
    breadth_bonus = round(min(9.0, 3.0 * math.log2(breadth + 1)), 2) if breadth > 1 else 0.0
    return round(sev_weight + best_status_weight + breadth_bonus, 2)


def cluster_findings(findings: Iterable[Any]) -> list[FindingCluster]:
    """Group near-duplicate findings and return the clusters ranked by impact, highest first."""
    groups: "OrderedDict[tuple[str, str, str], list[dict]]" = OrderedDict()
    for raw in findings:
        f = _as_dict(raw)
        groups.setdefault(cluster_key(f), []).append(f)

    clusters: list[FindingCluster] = []
    for key, members in groups.items():
        rep = max(members, key=_rep_sort_key)
        best_status = max((_status(m) for m in members), key=lambda s: _STATUS_RANK.get(s, 2))
        best_status_weight = max(_STATUS_WEIGHT.get(_status(m), 0) for m in members)
        max_sev = max((_sev(m) for m in members), key=lambda s: _SEVERITY_RANK.get(s, 0))
        urls = sorted({(m.get("url") or "") for m in members if m.get("url")})
        member_ids = [str(m.get("id") or "") for m in members]
        rep_id = str(rep.get("id") or "")
        clusters.append(FindingCluster(
            key=" | ".join(key),
            vuln_class=key[0],
            url_template=key[1],
            parameter=key[2],
            representative_id=rep_id,
            title=rep.get("title") or "",
            max_severity=max_sev,
            status=best_status,
            impact_score=_impact(_sev(rep), best_status_weight, len(urls) or len(members)),
            size=len(members),
            member_ids=member_ids,
            duplicate_ids=[mid for mid in member_ids if mid != rep_id],
            urls=urls,
        ))

    clusters.sort(key=lambda c: (-c.impact_score, -c.size, c.key))
    return clusters


# ---------------------------------------------------------------------------
# Dedup plan — which findings are safe to fold away
# ---------------------------------------------------------------------------


class DedupAction(BaseModel):
    """One cluster's plan: keep the representative, mark these draft near-duplicates as 'duplicate'."""

    cluster: FindingCluster
    keep_id: str
    duplicate_ids: list[str]


def plan_dedup(findings: Iterable[Any]) -> list[DedupAction]:
    """Work out which findings can be folded without ever touching a human's decision.

    Only *draft* members other than the representative are collapsed. A finding a human already advanced
    (confirmed / reported / accepted) or set aside (duplicate / informative / closed) is left exactly as it
    is, mirroring the rule that a hunt re-run must never downgrade an advanced status."""
    by_id: dict[str, dict] = {}
    for raw in findings:
        f = _as_dict(raw)
        by_id[str(f.get("id") or "")] = f

    actions: list[DedupAction] = []
    for cluster in cluster_findings(findings):
        collapsible = [
            fid for fid in cluster.duplicate_ids
            if _status(by_id.get(fid, {})) == "draft"
        ]
        if collapsible:
            actions.append(DedupAction(
                cluster=cluster,
                keep_id=cluster.representative_id,
                duplicate_ids=collapsible,
            ))
    return actions

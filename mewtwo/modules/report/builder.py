"""Report builder — assembles context from DB, enriches with AI, renders."""

from __future__ import annotations

import hashlib
import json
from datetime import date
from pathlib import Path

from ...db import get_db
from ...models.finding import Finding, Severity, FindingStatus, CVSSVector, Evidence
from ...storage.findings import FindingRepository
from ...utils.console import info, success


def _deserialize_finding(row: dict) -> Finding:
    """Convert a raw DB row dict to a Finding model."""
    cvss_raw = row.get("cvss_json") or row.get("cvss")
    cvss = None
    if cvss_raw and cvss_raw != "null":
        if isinstance(cvss_raw, str):
            cvss_raw = json.loads(cvss_raw)
        if cvss_raw:
            cvss = CVSSVector(**cvss_raw)

    steps_raw = row.get("reproduction_steps_json") or row.get("reproduction_steps") or "[]"
    steps = json.loads(steps_raw) if isinstance(steps_raw, str) else steps_raw

    ev_raw = row.get("evidence_json") or row.get("evidence") or "[]"
    ev_list = json.loads(ev_raw) if isinstance(ev_raw, str) else ev_raw
    evidence = [Evidence(**e) for e in ev_list if isinstance(e, dict)]

    refs_raw = row.get("references_json") or row.get("references") or "[]"
    references = json.loads(refs_raw) if isinstance(refs_raw, str) else refs_raw

    return Finding(
        id=row["id"],
        target_id=row["target_id"],
        title=row.get("title", ""),
        vuln_class=row.get("vuln_class", ""),
        severity=Severity(row.get("severity", "informational")),
        status=FindingStatus(row.get("status", "draft")),
        cvss=cvss,
        url=row.get("url", ""),
        parameter=row.get("parameter", ""),
        description=row.get("description", ""),
        impact=row.get("impact", ""),
        reproduction_steps=steps,
        evidence=evidence,
        remediation=row.get("remediation", ""),
        references=references,
        ai_generated=bool(row.get("ai_generated", 0)),
    )


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_report_context(
    db_path: Path,
    include_statuses: list[str] | None = None,
    use_ai: bool = True,
) -> dict:
    """Build the full template context dict for report rendering."""
    if include_statuses is None:
        include_statuses = ["confirmed", "reported", "accepted"]

    db = get_db(db_path)
    target_rows = list(db["targets"].rows)
    if not target_rows:
        raise RuntimeError("No target found in workspace.")

    target_row = target_rows[0]
    repo = FindingRepository(db)

    all_findings_rows = repo.for_target(target_row["id"])
    filtered = [
        f for f in all_findings_rows
        if f.get("status") in include_statuses
    ]

    findings = [_deserialize_finding(f) for f in filtered]
    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f.severity.value, 9))

    enrich_findings(findings, db_path, repo, use_ai=use_ai)
    exec_summary = build_executive_summary(db, target_row["name"], findings, use_ai=use_ai)

    class TargetStub:
        name = target_row["name"]
        platform = target_row.get("platform", "")
        program_url = target_row.get("program_url", "")

    # Convert findings to plain dicts for Jinja2
    findings_dicts = []
    for f in findings:
        d = f.model_dump(mode="json")
        if d.get("cvss") and not isinstance(d["cvss"], dict):
            d["cvss"] = None
        findings_dicts.append(d)

    return {
        "target": TargetStub(),
        "findings": findings_dicts,
        "executive_summary": exec_summary,
        "report_date": date.today().isoformat(),
    }


def enrich_findings(findings, db_path, repo, use_ai: bool = True) -> None:
    """Fill in any missing write-up (description, impact, repro steps, remediation) with AI, and
    save it back so the next report reuses it instead of paying again. A no-op without AI."""
    if not use_ai:
        return
    try:
        from ...modules.ai.client import AIClient
        client = AIClient()
    except Exception as e:
        info(f"AI enrichment skipped: {e}")
        return
    for finding in findings:
        if finding.description and finding.impact:
            continue
        try:
            info(f"Enriching: {finding.title[:50]}...")
            result = client.enrich_finding(finding.model_dump(mode="json"), db_path)
        except Exception as e:
            info(f"AI enrichment skipped: {e}")
            return
        if not result:
            continue
        if result.get("description"):
            finding.description = result["description"]
        if result.get("impact"):
            finding.impact = result["impact"]
        if result.get("reproduction_steps"):
            finding.reproduction_steps = result["reproduction_steps"]
        if result.get("remediation"):
            finding.remediation = result["remediation"]
        finding.ai_generated = True
        repo.update_fields(
            finding.id,
            description=finding.description,
            impact=finding.impact,
            reproduction_steps_json=json.dumps(finding.reproduction_steps),
            remediation=finding.remediation,
            ai_generated=1,
        )


def build_executive_summary(db, target_name: str, findings, use_ai: bool = True) -> str:
    """One-paragraph overview. Reuses the summary saved for exactly these findings if any, so an
    unchanged report costs nothing; falls back to a deterministic count when AI is off or fails."""
    if not (use_ai and findings):
        return _default_exec_summary(target_name, list(findings))
    try:
        from ...modules.ai.client import AIClient
        client = AIClient()
        findings_data = [
            {"title": f.title, "severity": f.severity.value, "impact": f.impact}
            for f in findings
        ]
        cached = _cached_summary(db, target_name, findings_data)
        if cached:
            return cached
        info("Writing executive summary...")
        summary = client.write_executive_summary(target_name, findings_data)
        _save_summary(db, target_name, findings_data, summary)
        return summary
    except Exception:
        return _default_exec_summary(target_name, list(findings))


def build_scan_report_context(
    db_path: Path,
    include_statuses: list[str] | None = None,
    use_ai: bool = True,
) -> dict:
    """Context for the scan report: confirmed findings grouped into unique bugs (clusters), triage-
    ordered, each with a ready-to-run curl PoC built from the representative finding's evidence.

    Consumes the findings triage module's clusters when present; otherwise groups by (class, host).
    """
    from .clusters import load_clusters

    if include_statuses is None:
        include_statuses = ["confirmed", "reported", "accepted"]

    db = get_db(db_path)
    target_rows = list(db["targets"].rows)
    if not target_rows:
        raise RuntimeError("No target found in workspace.")
    target_row = target_rows[0]

    repo = FindingRepository(db)
    rows = [f for f in repo.for_target(target_row["id"]) if f.get("status") in include_statuses]
    findings = [_deserialize_finding(f) for f in rows]

    enrich_findings(findings, db_path, repo, use_ai=use_ai)
    clusters = load_clusters(db, findings)

    # One line of the executive summary per unique bug, not per raw row.
    primaries = [c.primary for c in clusters]
    exec_summary = build_executive_summary(db, target_row["name"], primaries, use_ai=use_ai)

    class TargetStub:
        name = target_row["name"]
        platform = target_row.get("platform", "")
        program_url = target_row.get("program_url", "")

    return {
        "target": TargetStub(),
        "clusters": [_cluster_to_dict(c) for c in clusters],
        "findings_total": len(findings),
        "executive_summary": exec_summary,
        "report_date": date.today().isoformat(),
    }


def _cluster_to_dict(cluster) -> dict:
    """Flatten a FindingCluster into template context, with a runnable curl PoC + response excerpt.

    Session values in the curl are replaced with placeholders (keep_auth=False), so a shared report
    never carries the test account's cookies or tokens.
    """
    from .studio import curl_command, evidence_pair

    p = cluster.primary
    req = resp = None
    try:
        req, resp = evidence_pair(p)
    except Exception:
        req = resp = None

    poc_curl = curl_command(req) if req else ""
    response_excerpt = ""
    if resp:
        body = (resp.get("body") or "")[:1500]
        response_excerpt = f"HTTP/1.1 {resp['status']}\n{body}".rstrip()

    cvss = p.cvss.model_dump() if (p.cvss and p.cvss.score) else None

    return {
        "title": p.title,
        "vuln_class": p.vuln_class,
        "severity": cluster.severity,
        "status": p.status.value,
        "confidence": cluster.confidence,
        "source": cluster.source,
        "member_count": len(cluster.members),
        "cvss": cvss,
        "locations": [{"url": u, "parameter": par} for (u, par) in cluster.locations],
        "description": p.description,
        "impact": p.impact,
        "remediation": p.remediation,
        "reproduction_steps": list(p.reproduction_steps),
        "references": list(p.references),
        "poc_curl": poc_curl,
        "response_excerpt": response_excerpt,
    }


def _summary_key(target_name: str, findings_data: list[dict]) -> str:
    raw = json.dumps([target_name, findings_data], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def _cached_summary(db, target_name: str, findings_data: list[dict]) -> str:
    """The summary written last time for exactly these findings, if any (an unchanged report costs nothing)."""
    if "ai_cache" not in db.table_names():
        return ""
    rows = list(db["ai_cache"].rows_where("key = ?", [_summary_key(target_name, findings_data)]))
    return rows[0]["value"] if rows else ""


def _save_summary(db, target_name: str, findings_data: list[dict], summary: str) -> None:
    if summary:
        db["ai_cache"].insert(
            {"key": _summary_key(target_name, findings_data), "value": summary},
            pk="key", replace=True,
        )


def _default_exec_summary(target_name: str, findings: list[Finding]) -> str:
    from collections import Counter
    counts = Counter(f.severity.value for f in findings)
    parts = []
    for sev in ("critical", "high", "medium", "low", "informational"):
        if counts.get(sev, 0) > 0:
            parts.append(f"{counts[sev]} {sev}")
    return (
        f"This assessment of {target_name} identified {len(findings)} vulnerability(-ies): "
        + ", ".join(parts) + ". "
        "Findings should be prioritized by severity for remediation."
    )

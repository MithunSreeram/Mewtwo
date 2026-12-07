from __future__ import annotations

import json
from datetime import datetime

from ..models.finding import Finding
from .base import BaseRepository, _ser


class FindingRepository(BaseRepository):
    table_name = "findings"
    json_fields = [
        "reproduction_steps_json", "evidence_json",
        "references_json", "tags_json", "cvss_json",
    ]
    bool_fields = ["ai_generated"]

    def _existing_signature(self, finding: Finding) -> dict | None:
        """An open finding of the same class on the same URL+parameter is the same bug, not a new one.
        De-duping here keeps hunt re-runs and overlapping attack vectors from piling up identical findings."""
        if "findings" not in self.db.table_names():
            return None
        rows = list(self.db["findings"].rows_where(
            "target_id = ? AND vuln_class = ? AND url = ? AND IFNULL(parameter, '') = IFNULL(?, '')",
            [finding.target_id, finding.vuln_class, finding.url, finding.parameter]))
        return rows[0] if rows else None

    def upsert(self, finding: Finding) -> None:
        # Reuse the row of a matching existing finding (by signature), and never downgrade a status a
        # human already advanced (e.g. a hunt re-run must not flip a 'confirmed' finding back to 'draft').
        existing = self._existing_signature(finding)
        fid = existing["id"] if existing else finding.id
        finding.id = fid   # callers (evidence files, vector links) should see the canonical id
        status = existing["status"] if existing else finding.status.value
        discovered = existing["discovered_at"] if existing else _ser(finding.discovered_at)
        self.db["findings"].upsert({
            "id": fid,
            "target_id": finding.target_id,
            "title": finding.title,
            "vuln_class": finding.vuln_class,
            "severity": finding.severity.value,
            "status": status,
            "cvss_json": json.dumps(finding.cvss.model_dump() if finding.cvss else None),
            "url": finding.url,
            "parameter": finding.parameter,
            "description": finding.description,
            "impact": finding.impact,
            "reproduction_steps_json": json.dumps(finding.reproduction_steps),
            "evidence_json": json.dumps([e.model_dump() for e in finding.evidence]),
            "remediation": finding.remediation,
            "references_json": json.dumps(finding.references),
            "ai_generated": int(finding.ai_generated),
            "discovered_at": discovered,
            "updated_at": _ser(finding.updated_at),
            "tags_json": json.dumps(finding.tags),
        }, pk="id")

    def for_target(
        self,
        target_id: str,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[dict]:
        where = "target_id = ?"
        params: list = [target_id]
        if severity:
            where += " AND severity = ?"
            params.append(severity)
        if status:
            where += " AND status = ?"
            params.append(status)
        return [self._row_to_dict(dict(r))
                for r in self.db["findings"].rows_where(where, params)]

    def update_status(self, finding_id: str, status: str) -> None:
        self.db["findings"].update(finding_id, {
            "status": status,
            "updated_at": datetime.utcnow().isoformat(),
        })

    def update_fields(self, finding_id: str, **fields) -> None:
        fields["updated_at"] = datetime.utcnow().isoformat()
        self.db["findings"].update(finding_id, fields)

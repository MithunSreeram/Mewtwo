"""Database bootstrap — SQLite via sqlite-utils, schema creation."""

from __future__ import annotations

from pathlib import Path

import sqlite_utils


# ---------------------------------------------------------------------------
# Connection factory
# ---------------------------------------------------------------------------

def get_db(db_path: Path) -> sqlite_utils.Database:
    """Return an open sqlite-utils Database, creating schema if needed."""
    db = sqlite_utils.Database(db_path)
    _ensure_schema(db)
    return db


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

def _ensure_schema(db: sqlite_utils.Database) -> None:
    """Idempotently create all tables."""

    # targets
    if "targets" not in db.table_names():
        db["targets"].create({
            "id": str,
            "name": str,
            "slug": str,
            "platform": str,
            "program_url": str,
            "root_domain": str,
            "notes": str,
            "created_at": str,
            "updated_at": str,
        }, pk="id")
        db["targets"].create_index(["slug"], unique=True)
    elif "root_domain" not in db["targets"].columns_dict:
        # v0.1 databases: the column was never created (init crashed), add it now
        db["targets"].add_column("root_domain", str)

    # scope
    if "scope" not in db.table_names():
        db["scope"].create({
            "id": str,
            "target_id": str,
            "pattern": str,
            "scope_type": str,
            "notes": str,
        }, pk="id", foreign_keys=[("target_id", "targets", "id")])

    # sessions
    if "sessions" not in db.table_names():
        db["sessions"].create({
            "id": str,
            "target_id": str,
            "phase": str,
            "state_json": str,
            "notes": str,
            "created_at": str,
            "updated_at": str,
        }, pk="id", foreign_keys=[("target_id", "targets", "id")])

    # recon — subdomains
    if "subdomains" not in db.table_names():
        db["subdomains"].create({
            "id": str,
            "target_id": str,
            "hostname": str,
            "ip_addresses_json": str,
            "sources_json": str,
            "is_alive": int,
            "status_code": int,
            "discovered_at": str,
        }, pk="id")
        db["subdomains"].create_index(["target_id", "hostname"], unique=True, if_not_exists=True)

    # recon — ports
    if "ports" not in db.table_names():
        db["ports"].create({
            "id": str,
            "target_id": str,
            "host": str,
            "port": int,
            "protocol": str,
            "service": str,
            "version": str,
            "banner": str,
        }, pk="id")

    # recon — technologies
    if "technologies" not in db.table_names():
        db["technologies"].create({
            "id": str,
            "target_id": str,
            "host": str,
            "name": str,
            "version": str,
            "category": str,
            "confidence": int,
        }, pk="id")

    # recon — urls
    if "urls" not in db.table_names():
        db["urls"].create({
            "id": str,
            "target_id": str,
            "url": str,
            "method": str,
            "status_code": int,
            "content_type": str,
            "parameters_json": str,
            "forms_json": str,
            "interesting_headers_json": str,
        }, pk="id")
        db["urls"].create_index(["target_id", "url"], unique=True, if_not_exists=True)

    # recon — js_secrets
    if "js_secrets" not in db.table_names():
        db["js_secrets"].create({
            "id": str,
            "target_id": str,
            "source_url": str,
            "secret_type": str,
            "value": str,
            "confidence": str,
        }, pk="id")

    # attack_vectors
    if "attack_vectors" not in db.table_names():
        db["attack_vectors"].create({
            "id": str,
            "target_id": str,
            "category": str,
            "title": str,
            "description": str,
            "url": str,
            "parameters_json": str,
            "risk_rating": str,
            "rationale": str,
            "source_recon_ids_json": str,
            "checked": int,
            "finding_ids_json": str,
        }, pk="id")

    # v1.5 — plan layer: the objective graph (OPPLAN-lite) between surface map and hunt explore
    if "objectives" not in db.table_names():
        db["objectives"].create({
            "id": str,
            "target_id": str,
            "vector_id": str,       # an existing attack_vectors.id; the plan never holds a URL
            "bug_class": str,
            "title": str,
            "rationale": str,
            "priority": int,
            "blocked_by_json": str,
            "requires_signal_json": str,
            "confirms_signal_json": str,
            "acceptance": str,
            "status": str,          # pending / in-progress / passed / blocked / out-of-scope
            "outcome": str,         # finding / no-finding / blocked
            "signals_json": str,
        }, pk="id")

    # findings
    if "findings" not in db.table_names():
        db["findings"].create({
            "id": str,
            "target_id": str,
            "title": str,
            "vuln_class": str,
            "severity": str,
            "status": str,
            "cvss_json": str,
            "url": str,
            "parameter": str,
            "description": str,
            "impact": str,
            "reproduction_steps_json": str,
            "evidence_json": str,
            "remediation": str,
            "references_json": str,
            "ai_generated": int,
            "discovered_at": str,
            "updated_at": str,
            "tags_json": str,
        }, pk="id")

    # program profile (v0.3): rate limit, required headers, ineligible vuln types, rules notes
    if "program" not in db.table_names():
        db["program"].create({
            "target_id": str,
            "rate_limit": float,
            "headers": str,
            "excluded_vulns": str,
            "notes": str,
        }, pk="target_id")

    # v0.5 — captured traffic (HAR / Burp import) = the app model's raw material
    if "traffic" not in db.table_names():
        db["traffic"].create({
            "id": str,
            "target_id": str,
            "source": str,          # har / burp / authz-replay
            "session": str,         # who sent it (e.g. alice), "" if unknown
            "method": str,
            "url": str,
            "host": str,
            "path": str,
            "template": str,        # /api/orders/{id}
            "params_json": str,
            "req_headers_json": str,
            "req_body": str,
            "status": int,
            "resp_type": str,
            "resp_len": int,
            "resp_body": str,       # capped at 64 KB
            "in_scope": int,
            "imported_at": str,
        }, pk="id")
        db["traffic"].create_index(["target_id", "method", "url", "session"], if_not_exists=True)

    # v1.5 — authenticated-session profiles (the login recipes for `scan --as <name>`)
    if "auth_profiles" not in db.table_names():
        db["auth_profiles"].create({
            "id": str,
            "target_id": str,
            "name": str,
            "profile_json": str,
        }, pk="id")
        db["auth_profiles"].create_index(["target_id", "name"], unique=True, if_not_exists=True)

    if "authz_sessions" not in db.table_names():
        db["authz_sessions"].create({
            "id": str,
            "target_id": str,
            "name": str,
            "headers_json": str,    # auth headers this identity sends (Cookie, Authorization, ...)
            "notes": str,
        }, pk="id")
        db["authz_sessions"].create_index(["target_id", "name"], unique=True, if_not_exists=True)

    if "authz_results" not in db.table_names():
        db["authz_results"].create({
            "id": str,
            "target_id": str,
            "traffic_id": str,
            "template": str,
            "method": str,
            "url": str,
            "owner": str,
            "session": str,         # replayed as
            "status": int,
            "resp_len": int,
            "verdict": str,         # same / denied / different / public / error
            "detail": str,
            "raw_request": str,
            "raw_response": str,
            "run_at": str,
        }, pk="id")

    # v1.6 — the id-swap probe: objects a test account owns, and the cross-account check results.
    if "authz_objects" not in db.table_names():
        db["authz_objects"].create({
            "id": str,
            "target_id": str,
            "owner": str,           # the test account that owns this object
            "url": str,             # the full URL that returns it (object id included)
            "label": str,
            "method": str,          # only safe methods are ever sent
            "discovered": int,      # 1 = found from captured traffic, 0 = registered by hand
        }, pk="id")
        db["authz_objects"].create_index(["target_id", "owner"], if_not_exists=True)

    if "authz_crossref" not in db.table_names():
        db["authz_crossref"].create({
            "id": str,
            "target_id": str,
            "object_id": str,
            "template": str,        # /api/orders
            "owner": str,           # the account that owns the object
            "as_account": str,      # the account the request was sent as ("anonymous" for no auth)
            "url": str,
            "status": int,
            "resp_len": int,
            "verdict": str,         # leak / denied / different / public / owner-error / error
            "detail": str,
            "run_at": str,
        }, pk="id")
        db["authz_crossref"].create_index(["target_id"], if_not_exists=True)

    # v0.6 — recon snapshots (for `recon diff`) and the ideas board
    if "snapshots" not in db.table_names():
        db["snapshots"].create({
            "id": str,
            "target_id": str,
            "label": str,           # what produced it: recon run / crawl / app import
            "created_at": str,
            "data_json": str,       # {kind: [sorted items]}
        }, pk="id")

    # v1.0 — report studio: reproduction runs and manual checklist ticks
    if "repro_runs" not in db.table_names():
        db["repro_runs"].create({
            "id": str,
            "finding_id": str,
            "run_at": str,
            "status": int,
            "reproduced": int,      # 1 = same result as the saved evidence
            "detail": str,
            "raw_response": str,
        }, pk="id")

    if "report_checks" not in db.table_names():
        db["report_checks"].create({
            "id": str,              # finding_id:item
            "finding_id": str,
            "item": str,            # dup_searched / verified_by_hand
            "note": str,
            "at": str,
        }, pk="id")

    if "ideas" not in db.table_names():
        db["ideas"].create({
            "id": str,
            "target_id": str,
            "endpoint": str,
            "hypothesis": str,
            "rationale": str,
            "priority": str,        # high / medium / low
            "status": str,          # idea / testing / dead_end / finding
            "notes": str,
            "source": str,          # me / ai
            "created_at": str,
            "updated_at": str,
        }, pk="id")

    # Hot path: almost every read filters by target_id. Index the tables that lack one so large
    # workspaces (thousands of urls / traffic / findings) don't full-scan on every graph build or status.
    for tbl in ("ports", "technologies", "js_secrets", "attack_vectors", "findings",
                "authz_results", "scope", "snapshots", "ideas", "objectives"):
        if tbl in db.table_names() and "target_id" in db[tbl].columns_dict:
            db[tbl].create_index(["target_id"], if_not_exists=True)
    if "repro_runs" in db.table_names():
        db["repro_runs"].create_index(["finding_id"], if_not_exists=True)

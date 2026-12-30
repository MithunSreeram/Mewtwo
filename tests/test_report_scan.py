"""`mewtwo report scan` — one shareable write-up per scan.

Confirmed findings are grouped into unique bugs (the same issue across endpoints = one section), each
with a curl PoC whose session values are masked. When the findings triage module has written clusters,
the report uses them; otherwise it groups by class + host. No AI and no network in these tests.
"""
from __future__ import annotations

from mewtwo import config
from mewtwo.db import get_db
from mewtwo.models.finding import Evidence, Finding, FindingStatus, Severity
from mewtwo.storage.findings import FindingRepository


def _repo():
    db = get_db(config.db_path())
    tid = list(db["targets"].rows)[0]["id"]
    return db, tid, FindingRepository(db)


def _finding(tid, **kw):
    base = dict(target_id=tid, vuln_class="idor", severity=Severity.MEDIUM,
                status=FindingStatus.CONFIRMED, url="http://api.lab.test/x", parameter="id",
                description="desc", impact="impact")
    base.update(kw)
    return Finding(**base)


def _idor_with_evidence(tid):
    return _finding(
        tid, title="IDOR on /api/orders", severity=Severity.HIGH,
        url="http://api.lab.test/api/orders",
        reproduction_steps=["Log in as user B", "Request order 1001"],
        evidence=[
            Evidence(kind="request",
                     content="GET /api/orders?id=1001 HTTP/1.1\nHost: api.lab.test\nCookie: session=secret123\n\n"),
            Evidence(kind="response", content='HTTP/1.1 200 OK\n\n{"order":1001}'),
        ],
    )


def test_fallback_clusters_by_class_and_host(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    db, tid, repo = _repo()
    repo.upsert(_idor_with_evidence(tid))
    repo.upsert(_finding(tid, title="IDOR on /api/invoices", url="http://api.lab.test/api/invoices"))
    repo.upsert(_finding(tid, title="Reflected XSS in q", vuln_class="xss", severity=Severity.MEDIUM,
                         url="http://www.lab.test/search", parameter="q"))
    repo.upsert(_finding(tid, title="Draft only", status=FindingStatus.DRAFT,
                         url="http://www.lab.test/draft"))

    out = tmp_path / "scan"
    r = cli("report", "scan", "--no-ai", "-o", str(out))
    assert r.exit_code == 0, r.output
    md = (tmp_path / "scan.md").read_text()

    # Two IDOR endpoints on one host collapse into one bug with two locations; the draft is excluded.
    assert "2 unique bug(s) from 3 finding(s)" in r.output
    assert "/api/orders" in md and "/api/invoices" in md
    assert "Draft only" not in md
    # Severity is the most severe member (HIGH), and HIGH sorts above the MEDIUM xss cluster.
    assert md.index("IDOR on /api/orders") < md.index("Reflected XSS in q")
    assert "**Severity:** HIGH" in md
    # The PoC curl is built from the finding that has request evidence, with the cookie masked.
    assert "curl -i -s -X GET 'http://api.lab.test/api/orders?id=1001'" in md
    assert "secret123" not in md and "<COOKIE_OF_TEST_ACCOUNT>" in md


def test_html_render_is_well_formed(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    _, tid, repo = _repo()
    repo.upsert(_idor_with_evidence(tid))

    out = tmp_path / "scan"
    r = cli("report", "scan", "--format", "html", "--no-ai", "-o", str(out))
    assert r.exit_code == 0, r.output
    html = (tmp_path / "scan.html").read_text()
    assert html.startswith("<!DOCTYPE html>") and "</html>" in html
    assert "IDOR on /api/orders" in html and 'class="severity sev-high"' in html
    # Autoescaped curl: the cookie placeholder is present, the real secret is not.
    assert "secret123" not in html and "COOKIE_OF_TEST_ACCOUNT" in html


def test_triage_clusters_override_the_fallback(cli, tmp_path):
    """When the triage module has written a finding_clusters table, the report uses its grouping,
    representative (is_primary) and order (rank) — across class/host, which the fallback never would."""
    cli("init", "Lab", "--domain", "lab.test")
    db, tid, repo = _repo()
    repo.upsert(_idor_with_evidence(tid))
    repo.upsert(_finding(tid, title="Reflected XSS in q", vuln_class="xss", severity=Severity.MEDIUM,
                         url="http://www.lab.test/search", parameter="q"))
    repo.upsert(_finding(tid, title="Open redirect", vuln_class="open_redirect", severity=Severity.LOW,
                         url="http://www.lab.test/go", parameter="next"))

    ids = {row["title"]: row["id"] for row in db["findings"].rows}
    # One cluster (high rank value = lower priority) bundles the IDOR + XSS, with XSS as representative.
    # A separate, higher-priority cluster (rank 1) holds the low-severity open redirect.
    db["finding_clusters"].insert_all([
        {"finding_id": ids["Reflected XSS in q"], "cluster_id": "C1", "is_primary": 1,
         "rank": 5.0, "confidence": "high"},
        {"finding_id": ids["IDOR on /api/orders"], "cluster_id": "C1", "is_primary": 0,
         "rank": 5.0, "confidence": "high"},
        {"finding_id": ids["Open redirect"], "cluster_id": "C2", "is_primary": 1,
         "rank": 1.0, "confidence": "medium"},
    ], pk="id")

    out = tmp_path / "scan"
    r = cli("report", "scan", "--no-ai", "-o", str(out))
    assert r.exit_code == 0, r.output
    md = (tmp_path / "scan.md").read_text()

    assert "2 unique bug(s) from 3 finding(s)" in r.output
    # Rank 1 cluster is reported before the rank 5 cluster, even though it is the lower severity.
    assert md.index("Open redirect") < md.index("Reflected XSS in q")
    # The XSS is the representative (is_primary) of its cluster, and the IDOR is folded in as a location.
    assert "### 2. Reflected XSS in q" in md
    assert "/api/orders" in md and "/search" in md
    assert "Confidence:** high" in md


def test_include_all_picks_up_drafts(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    _, tid, repo = _repo()
    repo.upsert(_finding(tid, title="Draft finding", status=FindingStatus.DRAFT,
                         url="http://www.lab.test/d", vuln_class="xss"))

    assert cli("report", "scan", "--no-ai", "-o", str(tmp_path / "a")).exit_code == 0
    assert not (tmp_path / "a.md").exists()  # nothing confirmed → no file written

    r = cli("report", "scan", "--no-ai", "--include", "all", "-o", str(tmp_path / "b"))
    assert r.exit_code == 0 and (tmp_path / "b.md").read_text().count("Draft finding") >= 1


def test_no_confirmed_findings_is_a_friendly_message(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    r = cli("report", "scan", "--no-ai", "-o", str(tmp_path / "x"))
    assert r.exit_code == 0
    assert "No confirmed findings" in r.output
    assert not (tmp_path / "x.md").exists()

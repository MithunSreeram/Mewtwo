"""`mewtwo report scan` — one shareable write-up per scan.

Confirmed findings are grouped into unique bugs by the findings triage module (near-duplicate findings
across id-templated sibling endpoints fold into one section), ordered by impact, each with a curl PoC
whose session values are masked. No AI and no network in these tests.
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


def _with_evidence(f: Finding) -> Finding:
    path = f.url.split("lab.test", 1)[1]
    f.evidence = [
        Evidence(kind="request",
                 content=f"GET {path} HTTP/1.1\nHost: api.lab.test\nCookie: session=secret123\n\n"),
        Evidence(kind="response", content='HTTP/1.1 200 OK\n\n{"ok":true}'),
    ]
    return f


def test_id_sibling_findings_fold_into_one_bug(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    db, tid, repo = _repo()
    # Same IDOR on two id-templated sibling endpoints -> one bug (the triage module folds them).
    repo.upsert(_with_evidence(_finding(tid, title="IDOR on user profile", severity=Severity.HIGH,
                                        url="http://api.lab.test/users/1/profile")))
    repo.upsert(_finding(tid, title="IDOR on user profile (other id)", severity=Severity.MEDIUM,
                         url="http://api.lab.test/users/2/profile"))
    # A genuinely distinct endpoint stays its own bug.
    repo.upsert(_finding(tid, title="Reflected XSS in q", vuln_class="xss", severity=Severity.MEDIUM,
                         url="http://www.lab.test/search", parameter="q"))

    out = tmp_path / "scan"
    r = cli("report", "scan", "--no-ai", "-o", str(out))
    assert r.exit_code == 0, r.output
    md = (tmp_path / "scan.md").read_text()

    assert "2 unique bug(s) from 3 finding(s)" in r.output
    # The two sibling endpoints are one section listing both locations, at the most-severe severity.
    assert "/users/1/profile" in md and "/users/2/profile" in md
    assert "**Severity:** HIGH" in md
    # The PoC curl is built from the member that has request evidence, with the cookie masked.
    assert "curl -i -s -X GET http://api.lab.test/users/1/profile" in md
    assert "secret123" not in md and "<COOKIE_OF_TEST_ACCOUNT>" in md


def test_sections_are_ordered_by_impact(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    _, tid, repo = _repo()
    repo.upsert(_finding(tid, title="Low issue", vuln_class="open_redirect", severity=Severity.LOW,
                         url="http://www.lab.test/go", parameter="next"))
    repo.upsert(_finding(tid, title="Critical issue", vuln_class="sqli", severity=Severity.CRITICAL,
                         url="http://api.lab.test/item", parameter="id"))

    out = tmp_path / "scan"
    assert cli("report", "scan", "--no-ai", "-o", str(out)).exit_code == 0
    md = (tmp_path / "scan.md").read_text()
    assert md.index("Critical issue") < md.index("Low issue")


def test_html_render_is_well_formed(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    _, tid, repo = _repo()
    repo.upsert(_with_evidence(_finding(tid, title="IDOR on user profile", severity=Severity.HIGH,
                                        url="http://api.lab.test/users/1/profile")))

    out = tmp_path / "scan"
    r = cli("report", "scan", "--format", "html", "--no-ai", "-o", str(out))
    assert r.exit_code == 0, r.output
    html = (tmp_path / "scan.html").read_text()
    assert html.startswith("<!DOCTYPE html>") and "</html>" in html
    assert "IDOR on user profile" in html and 'class="severity sev-high"' in html
    assert "secret123" not in html and "COOKIE_OF_TEST_ACCOUNT" in html


def test_include_all_picks_up_drafts(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    _, tid, repo = _repo()
    repo.upsert(_finding(tid, title="Draft finding", status=FindingStatus.DRAFT,
                         url="http://www.lab.test/d", vuln_class="xss"))

    assert cli("report", "scan", "--no-ai", "-o", str(tmp_path / "a")).exit_code == 0
    assert not (tmp_path / "a.md").exists()  # nothing confirmed -> no file written

    r = cli("report", "scan", "--no-ai", "--include", "all", "-o", str(tmp_path / "b"))
    assert r.exit_code == 0 and (tmp_path / "b.md").read_text().count("Draft finding") >= 1


def test_no_confirmed_findings_is_a_friendly_message(cli, tmp_path):
    cli("init", "Lab", "--domain", "lab.test")
    r = cli("report", "scan", "--no-ai", "-o", str(tmp_path / "x"))
    assert r.exit_code == 0
    assert "No confirmed findings" in r.output
    assert not (tmp_path / "x.md").exists()

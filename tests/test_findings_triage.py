"""Findings triage: near-duplicate findings fold into impact-ranked clusters, and `dedup --apply` collapses
only draft near-duplicates — a human's advanced status is never touched. This is the layer above the
exact-signature dedup in FindingRepository.upsert (see test_findings_dedup.py)."""
from mewtwo import config
from mewtwo.db import get_db
from mewtwo.models.finding import Finding, FindingStatus
from mewtwo.modules.findings.triage import (
    cluster_findings,
    cluster_key,
    plan_dedup,
    url_template,
)
from mewtwo.storage.findings import FindingRepository


def _f(tid, url, vuln_class="idor", severity="high", parameter="id",
       status=FindingStatus.DRAFT, title=None, cvss=None):
    return Finding(
        target_id=tid,
        title=title or f"{vuln_class} on {url}",
        vuln_class=vuln_class,
        severity=severity,
        status=status,
        url=url,
        parameter=parameter,
        cvss=cvss,
    )


# ---------------------------------------------------------------------------
# URL templating
# ---------------------------------------------------------------------------

def test_url_template_folds_numeric_ids():
    a = url_template("https://api.x/users/1/orders")
    b = url_template("https://api.x/users/987/orders")
    assert a == b == "https://api.x/users/{id}/orders"


def test_url_template_folds_uuid_hex_and_query_values():
    assert url_template("https://x/o/3f2a1b4c-5d6e-7f80-9a1b-2c3d4e5f6071") == "https://x/o/{uuid}"
    assert url_template("https://x/o/deadbeefdeadbeef12") == "https://x/o/{hex}"
    # Query values drop; the sorted set of keys stays, so ?id=1&sort=asc == ?id=9&sort=desc
    assert url_template("https://x/s?id=1&sort=asc") == url_template("https://x/s?id=9&sort=desc")
    assert url_template("https://x/s?id=1&sort=asc") == "https://x/s?id&sort"


def test_url_template_keeps_real_words_and_hosts_apart():
    # A plain word or a slug is not an id — distinct endpoints stay distinct.
    assert url_template("https://x/users/profile") == "https://x/users/profile"
    assert url_template("https://x/report-2024") == "https://x/report-2024"
    # Different hosts never merge.
    assert url_template("https://a.x/p/1") != url_template("https://b.x/p/1")


# ---------------------------------------------------------------------------
# Clustering
# ---------------------------------------------------------------------------

def test_id_variants_collapse_to_one_cluster():
    tid = "t1"
    findings = [
        _f(tid, "https://api.x/users/1/orders"),
        _f(tid, "https://api.x/users/2/orders"),
        _f(tid, "https://api.x/users/3/orders"),
    ]
    clusters = cluster_findings(findings)
    assert len(clusters) == 1
    c = clusters[0]
    assert c.size == 3
    assert len(c.urls) == 3
    assert len(c.duplicate_ids) == 2
    assert c.representative_id in c.member_ids


def test_different_vuln_class_or_param_stays_separate():
    tid = "t1"
    findings = [
        _f(tid, "https://api.x/users/1", vuln_class="idor", parameter="id"),
        _f(tid, "https://api.x/users/1", vuln_class="xss", parameter="id"),
        _f(tid, "https://api.x/users/1", vuln_class="idor", parameter="account"),
    ]
    clusters = cluster_findings(findings)
    assert len(clusters) == 3


def test_ranked_by_impact_critical_leads():
    tid = "t1"
    findings = [
        _f(tid, "https://x/low/1", vuln_class="info_disclosure", severity="low"),
        _f(tid, "https://x/crit/1", vuln_class="sqli", severity="critical"),
        _f(tid, "https://x/med/1", vuln_class="cors", severity="medium"),
    ]
    clusters = cluster_findings(findings)
    sevs = [c.max_severity for c in clusters]
    assert sevs == ["critical", "medium", "low"]


def test_breadth_raises_impact_without_jumping_a_tier():
    tid = "t1"
    one = cluster_findings([_f(tid, "https://x/a/1", severity="high")])[0]
    many = cluster_findings([_f(tid, f"https://x/b/{i}", severity="high") for i in range(1, 9)])[0]
    # More affected endpoints => higher impact for the same severity...
    assert many.impact_score > one.impact_score
    # ...but breadth never lifts a high above a critical.
    crit = cluster_findings([_f(tid, "https://x/c/1", vuln_class="sqli", severity="critical")])[0]
    assert crit.impact_score > many.impact_score


def test_representative_prefers_confirmed_then_cvss():
    tid = "t1"
    confirmed = _f(tid, "https://x/u/1", status=FindingStatus.CONFIRMED, title="confirmed one")
    draft = _f(tid, "https://x/u/2", status=FindingStatus.DRAFT, title="draft one")
    c = cluster_findings([draft, confirmed])[0]
    assert c.representative_id == confirmed.id
    assert c.status == "confirmed"
    assert c.title == "confirmed one"


# ---------------------------------------------------------------------------
# Dedup plan + apply (over the real repository)
# ---------------------------------------------------------------------------

def test_plan_dedup_only_collapses_draft_non_representatives():
    tid = "t1"
    # The most-advanced finding (reported) becomes the representative; the confirmed one is a non-rep
    # member but is left alone because only drafts collapse.
    reported = _f(tid, "https://x/u/1", status=FindingStatus.REPORTED)
    confirmed = _f(tid, "https://x/u/2", status=FindingStatus.CONFIRMED)
    dup_draft = _f(tid, "https://x/u/3", status=FindingStatus.DRAFT)
    actions = plan_dedup([reported, confirmed, dup_draft])
    assert len(actions) == 1
    a = actions[0]
    assert a.keep_id == reported.id                   # most-advanced status is kept
    assert a.duplicate_ids == [dup_draft.id]          # confirmed and reported are both left alone


def test_dedup_apply_marks_duplicates_and_keeps_report_set(cli, mewtwo_home):
    cli("init", "Lab", "--domain", "lab.test")
    db = get_db(config.db_path())
    tid = list(db["targets"].rows)[0]["id"]
    repo = FindingRepository(db)

    # Three id-variants of one IDOR — a classic noisy hunt result.
    for i in (1, 2, 3):
        repo.upsert(_f(tid, f"https://api.x/users/{i}/orders"))
    assert db["findings"].count == 3

    findings = repo.for_target(tid)
    actions = plan_dedup(findings)
    assert len(actions) == 1
    for a in actions:
        for fid in a.duplicate_ids:
            repo.update_status(fid, "duplicate")

    statuses = sorted(r["status"] for r in db["findings"].rows)
    assert statuses == ["draft", "duplicate", "duplicate"]   # one representative survives


def test_dedup_cli_preview_then_apply(cli, mewtwo_home):
    cli("init", "Lab", "--domain", "lab.test")
    db = get_db(config.db_path())
    tid = list(db["targets"].rows)[0]["id"]
    repo = FindingRepository(db)
    for i in (1, 2, 3, 4):
        repo.upsert(_f(tid, f"https://api.x/acct/{i}/card", vuln_class="idor"))

    preview = cli("findings", "dedup")
    assert preview.exit_code == 0
    assert db["findings"].count_where("status = 'duplicate'", []) == 0   # preview changes nothing

    applied = cli("findings", "dedup", "--apply")
    assert applied.exit_code == 0
    assert db["findings"].count_where("status = 'duplicate'", []) == 3   # 4 → 1 representative + 3 dups


def test_triage_cli_lists_clusters(cli, mewtwo_home):
    cli("init", "Lab", "--domain", "lab.test")
    db = get_db(config.db_path())
    tid = list(db["targets"].rows)[0]["id"]
    repo = FindingRepository(db)
    repo.upsert(_f(tid, "https://x/users/1", vuln_class="idor", severity="high"))
    repo.upsert(_f(tid, "https://x/users/2", vuln_class="idor", severity="high"))
    repo.upsert(_f(tid, "https://x/login", vuln_class="sqli", severity="critical", parameter="user"))

    res = cli("findings", "triage")
    assert res.exit_code == 0
    assert "2 cluster(s) from 3 finding(s)" in res.output
    assert "1 near-duplicate(s) fold in" in res.output


def test_cluster_key_is_stable_for_equivalent_urls():
    assert cluster_key(_f("t", "https://x/u/1?p=a")) == cluster_key(_f("t", "https://x/u/9?p=b"))

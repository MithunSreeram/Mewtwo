"""Findings are de-duped by signature (class + url + parameter): hunt re-runs and overlapping vectors must not
pile up identical findings, and a re-run must never downgrade a status a human already advanced."""
from mewtwo import config
from mewtwo.db import get_db
from mewtwo.models.finding import Finding, FindingStatus
from mewtwo.storage.findings import FindingRepository


def _finding(tid, status=FindingStatus.DRAFT, title="Reflected XSS in q"):
    return Finding(target_id=tid, title=title, vuln_class="xss", severity="medium", status=status,
                   url="http://lab/search?q=hi", parameter="q", description="reflected")


def test_same_signature_upserts_once(cli, mewtwo_home):
    cli("init", "Lab", "--domain", "lab.test")
    db = get_db(config.db_path())
    tid = list(db["targets"].rows)[0]["id"]
    repo = FindingRepository(db)

    repo.upsert(_finding(tid))
    repo.upsert(_finding(tid, title="Reflected XSS in q (retry)"))   # same class+url+param → same row

    rows = list(db["findings"].rows_where("target_id = ?", [tid]))
    assert len(rows) == 1
    assert rows[0]["title"] == "Reflected XSS in q (retry)"           # latest details win


def test_rerun_does_not_downgrade_confirmed(cli, mewtwo_home):
    cli("init", "Lab", "--domain", "lab.test")
    db = get_db(config.db_path())
    tid = list(db["targets"].rows)[0]["id"]
    repo = FindingRepository(db)

    repo.upsert(_finding(tid))
    fid = list(db["findings"].rows)[0]["id"]
    repo.update_status(fid, "confirmed")

    repo.upsert(_finding(tid))                                       # a hunt re-run comes in as draft
    rows = list(db["findings"].rows_where("target_id = ?", [tid]))
    assert len(rows) == 1 and rows[0]["status"] == "confirmed"        # human's status preserved


def test_different_parameter_is_a_separate_finding(cli, mewtwo_home):
    cli("init", "Lab", "--domain", "lab.test")
    db = get_db(config.db_path())
    tid = list(db["targets"].rows)[0]["id"]
    repo = FindingRepository(db)

    repo.upsert(_finding(tid))
    f2 = _finding(tid)
    f2.parameter = "search"
    repo.upsert(f2)
    assert len(list(db["findings"].rows_where("target_id = ?", [tid]))) == 2

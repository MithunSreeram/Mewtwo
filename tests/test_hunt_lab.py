"""v0.2: the full pipeline runs against the lab: crawl -> surface map -> hunt -> findings."""
import sqlite3

import pytest

from mewtwo import config


@pytest.fixture
def hunted(cli, mewtwo_home, lab):
    cli("init", "Local Lab", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")  # the lab can take it; real programs set their own limit
    assert cli("recon", "crawl", f"http://{lab}").exit_code == 0
    assert cli("surface", "map", "--no-ai").exit_code == 0
    r = cli("hunt", "run", "--no-ai")
    assert r.exit_code == 0, r.output
    db = sqlite3.connect(config.db_path())
    return [(t, u) for t, u in db.execute("select title, url from findings")]


def _has(findings, cls, path):
    return any(cls in t and path in u for t, u in findings)


def test_finds_reflected_xss(hunted):
    assert _has(hunted, "XSS", "/search")


def test_finds_open_redirect(hunted):
    assert _has(hunted, "Open Redirect", "/go")


def test_no_xss_on_escaped_page(hunted):
    assert not _has(hunted, "XSS", "/safe")


def test_no_xss_on_json_api(hunted):
    assert not _has(hunted, "XSS", "/api/user")


def test_finds_path_traversal(hunted):
    assert _has(hunted, "Traversal", "/file")


def test_finds_javascript_url_xss(hunted):
    assert _has(hunted, "XSS", "/link")


def test_finds_error_based_sqli(hunted):
    assert _has(hunted, "SQL Injection", "/item")


def test_no_sqli_on_page_that_always_mentions_sql_errors(hunted):
    assert not _has(hunted, "SQL Injection", "/docs")


def test_no_upload_vector_for_plain_file_param(cli, hunted):
    import sqlite3

    from mewtwo import config

    db = sqlite3.connect(config.db_path())
    titles = [t for (t,) in db.execute("select title from attack_vectors")]
    assert not any("upload" in t.lower() for t in titles)


def test_open_redirect_never_contacts_the_canary(hunted):
    import json

    from mewtwo import config

    log = (config.require_active_workspace() / "requests.jsonl").read_text().splitlines()
    assert not any("mewtwo-redirect.example" in (json.loads(l)["url"].split("?")[0]) for l in log)


def test_sqli_probes_are_read_only():
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "mewtwo/modules/hunt/checks/sqli.py").read_text().upper()
    for word in ("DROP ", "DELETE ", "UPDATE ", "INSERT ", "TRUNCATE "):
        assert word not in src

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


@pytest.mark.xfail(reason="v0.4: XSS check ignores reflection context (javascript: payload on escaped page)", strict=True)
def test_no_xss_on_escaped_page(hunted):
    assert not _has(hunted, "XSS", "/safe")


@pytest.mark.xfail(reason="v0.4: XSS check ignores content type (JSON API)", strict=True)
def test_no_xss_on_json_api(hunted):
    assert not _has(hunted, "XSS", "/api/user")


@pytest.mark.xfail(reason="v0.4: surface map labels ?name= as file upload, path traversal not tested", strict=True)
def test_finds_path_traversal(hunted):
    assert _has(hunted, "Traversal", "/file")

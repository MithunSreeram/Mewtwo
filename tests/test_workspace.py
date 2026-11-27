"""v0.2: a fresh install can create a workspace and remembers the root domain."""
import sqlite3

from mewtwo import config


def test_init_creates_workspace_with_root_domain(cli, mewtwo_home):
    r = cli("init", "Local Lab", "--platform", "other", "--domain", "example.test")
    assert r.exit_code == 0, r.output
    db = sqlite3.connect(config.db_path())
    row = db.execute("select slug, root_domain from targets").fetchone()
    assert row == ("local-lab", "example.test")


def test_init_without_domain_stores_no_guess(cli, mewtwo_home):
    r = cli("init", "HackerOne Example")
    assert r.exit_code == 0, r.output
    db = sqlite3.connect(config.db_path())
    assert db.execute("select root_domain from targets").fetchone()[0] in ("", None)


def test_old_database_gets_root_domain_column(tmp_path):
    """A v0.1 database (no root_domain column) is upgraded when opened."""
    import sqlite_utils

    from mewtwo.db import get_db

    path = tmp_path / "old.db"
    old = sqlite_utils.Database(path)
    old["targets"].create({"id": str, "name": str, "slug": str}, pk="id")
    assert "root_domain" in get_db(path)["targets"].columns_dict

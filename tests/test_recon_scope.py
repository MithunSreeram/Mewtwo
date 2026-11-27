"""v0.2: recon uses the domain the hunter gives it, never one guessed from the workspace name."""
import asyncio

import pytest

from mewtwo.models.target import Target
from mewtwo.modules.recon import runner


def test_recon_run_requires_a_domain(cli, mewtwo_home):
    cli("init", "HackerOne Example")  # no --domain
    r = cli("recon", "run", "--only", "urls", "--no-ai")
    assert r.exit_code != 0
    assert "root domain" in r.output.lower()


def test_runner_refuses_to_guess_domain(tmp_path):
    target = Target(name="HackerOne Example", slug="hackerone-example", platform="")
    with pytest.raises(ValueError):
        asyncio.run(runner.run_full_recon(target, tmp_path / "x.db", scope_patterns=[], steps={"urls"}))


def test_recon_crawls_the_given_domain_over_http(cli, mewtwo_home, lab):
    cli("init", "Local Lab", "--domain", "unused.example")
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")  # the lab can take it; real programs set their own limit
    r = cli("recon", "run", "-d", lab, "--only", "urls", "--no-ai")
    assert r.exit_code == 0, r.output
    assert "unused.example" not in r.output
    assert "URLs: 10 discovered" in r.output


def test_recon_refuses_without_in_scope_rules(cli, mewtwo_home):
    cli("init", "Acme", "--domain", "example.com")
    r = cli("recon", "run", "--only", "urls", "--no-ai")
    assert r.exit_code != 0
    assert "scope add" in r.output

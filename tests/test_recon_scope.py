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
    assert "URLs: 11 discovered" in r.output  # 11 lab routes incl. /greet (SSTI)


def test_recon_refuses_without_in_scope_rules(cli, mewtwo_home):
    cli("init", "Acme", "--domain", "example.com")
    r = cli("recon", "run", "--only", "urls", "--no-ai")
    assert r.exit_code != 0
    assert "scope add" in r.output


@pytest.fixture
def no_nmap(monkeypatch):
    """Record port-scan calls instead of running nmap."""
    from mewtwo.modules.recon import ports

    calls = []

    async def fake_scan(target_id, host, top_ports=1000, ports=None):
        calls.append(host)
        return []

    monkeypatch.setattr(ports, "scan_ports", fake_scan)
    return calls


def test_manual_port_scan_refuses_out_of_scope_hosts(cli, mewtwo_home, no_nmap):
    cli("init", "Local Lab", "--domain", "lab.test")
    cli("scope", "add", "127.0.0.1", "--type", "in")
    for host in ("scanme.example.org", "http://scanme.example.org/", "-iL /etc/hosts"):
        r = cli("recon", "ports", host)
        assert r.exit_code != 0, r.output
    assert no_nmap == []
    r = cli("recon", "ports", "127.0.0.1")
    assert r.exit_code == 0, r.output
    assert no_nmap == ["127.0.0.1"]


def test_manual_port_scan_respects_out_of_scope_rules_and_dry_run(cli, mewtwo_home, no_nmap):
    cli("init", "Local Lab", "--domain", "lab.test")
    cli("scope", "add", "*.lab.test", "--type", "in")
    cli("scope", "add", "admin.lab.test", "--type", "out")
    assert cli("recon", "ports", "admin.lab.test").exit_code != 0
    r = cli("--dry-run", "recon", "ports", "www.lab.test")
    assert r.exit_code == 0 and "would port-scan www.lab.test" in r.output, r.output
    assert no_nmap == []

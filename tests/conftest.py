"""Shared fixtures: an isolated MEWTWO_HOME per test and the local vulnerable lab."""
from __future__ import annotations

import pytest
from click.testing import CliRunner

from tests.lab import app as lab_app


@pytest.fixture
def mewtwo_home(tmp_path, monkeypatch):
    home = tmp_path / "mewtwo-home"
    monkeypatch.setenv("MEWTWO_HOME", str(home))
    monkeypatch.delenv("MEWTWO_WORKSPACES_DIR", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)  # tests never call the AI
    return home


@pytest.fixture(scope="session")
def lab():
    server, addr = lab_app.start()
    yield addr
    server.shutdown()


@pytest.fixture
def cli(mewtwo_home):
    from mewtwo.cli import cli as root

    runner = CliRunner()

    def run(*args: str):
        result = runner.invoke(root, list(args), catch_exceptions=False)
        return result

    return run

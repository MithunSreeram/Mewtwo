"""Tests for the AI model cascade (judgment vs bulk) and usage/cost accounting."""

from __future__ import annotations

from pathlib import Path

import pytest

from mewtwo import config
from mewtwo.modules.ai import usage


class _FakeUsage:
    """Mimics an Anthropic response.usage object."""
    def __init__(self, input_tokens=0, output_tokens=0,
                 cache_read_input_tokens=0, cache_creation_input_tokens=0):
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.cache_read_input_tokens = cache_read_input_tokens
        self.cache_creation_input_tokens = cache_creation_input_tokens


# --- pricing -------------------------------------------------------------

def test_cost_opus():
    # 1M input + 1M output on opus-5-5 = $4 + $20
    assert usage.cost_usd("claude-opus-5-5", 1_000_000, 1_000_000) == pytest.approx(24.0)


def test_cost_haiku_is_much_cheaper():
    opus = usage.cost_usd("claude-opus-5-5", 100_000, 40_000)
    haiku = usage.cost_usd("claude-haiku-5-5", 100_000, 40_000)
    assert haiku < opus / 15  # at least ~15x cheaper on the same tokens


def test_unknown_model_falls_back_not_zero():
    assert usage.cost_usd("some-future-model", 1_000_000, 0) > 0


def test_cache_read_discounted():
    # cache reads are far cheaper than fresh input
    fresh = usage.cost_usd("claude-opus-5-5", 1_000_000, 0)
    cached = usage.cost_usd("claude-opus-5-5", 0, 0, cache_read_tokens=1_000_000)
    assert cached < fresh


# --- config cascade defaults --------------------------------------------

def test_default_model_tiers(monkeypatch):
    monkeypatch.delenv("MEWTWO_MODEL", raising=False)
    monkeypatch.delenv("MEWTWO_FAST_MODEL", raising=False)
    assert config.model() == "claude-sonnet-5-5"
    assert config.fast_model() == "claude-haiku-5-5"
    assert config.fast_model() != config.model()


def test_fast_model_env_override(monkeypatch):
    monkeypatch.setenv("MEWTWO_FAST_MODEL", "claude-sonnet-5-5")
    assert config.fast_model() == "claude-sonnet-5-5"


# --- record + summarize roundtrip ---------------------------------------

def test_record_and_summarize(tmp_path: Path):
    usage.record(tmp_path, "ideas", "claude-sonnet-5-5", _FakeUsage(10_000, 2_000))
    usage.record(tmp_path, "hunt_triage", "claude-haiku-5-5", _FakeUsage(3_000, 500))
    usage.record(tmp_path, "hunt_triage", "claude-haiku-5-5", _FakeUsage(3_000, 500))

    data = usage.summarize(tmp_path)
    assert data["overall"]["calls"] == 3
    assert data["overall"]["input_tokens"] == 16_000
    assert data["overall"]["cost_usd"] > 0
    assert data["by_model"]["claude-haiku-5-5"]["calls"] == 2
    assert data["by_task"]["ideas"]["calls"] == 1
    # haiku's two triage calls should cost less than the single sonnet ideas call
    assert data["by_model"]["claude-haiku-5-5"]["cost_usd"] < data["by_model"]["claude-sonnet-5-5"]["cost_usd"]


def test_summarize_empty(tmp_path: Path):
    data = usage.summarize(tmp_path)
    assert data["overall"]["calls"] == 0


def test_record_never_raises(tmp_path: Path):
    # None usage / None workspace must be no-ops, not errors
    usage.record(None, "t", "m", _FakeUsage(1, 1))
    usage.record(tmp_path, "t", "m", None)


# --- the cascade routes the two bulk tasks to the fast model ------------

def test_bulk_tasks_use_fast_model(monkeypatch):
    from mewtwo.modules.ai.client import AIClient

    client = AIClient(api_key="test-key", model="claude-sonnet-5-5",
                      fast_model="claude-haiku-5-5")

    seen: dict[str, str] = {}

    def fake_tool(system, messages, tool, max_tokens=4096, model=None, task="tool"):
        seen[task] = model or client.model
        return {}

    monkeypatch.setattr(client, "complete_with_tool", fake_tool)

    client.triage_finding("xss", "http://x", "evidence")
    client.enrich_finding({"title": "t", "vuln_class": "xss"})
    client.suggest_ideas({"endpoints": []})

    assert seen["hunt_triage"] == "claude-haiku-5-5"
    assert seen["finding_enrich"] == "claude-haiku-5-5"
    assert seen["ideas"] == "claude-sonnet-5-5"  # judgment work stays on the judgment model

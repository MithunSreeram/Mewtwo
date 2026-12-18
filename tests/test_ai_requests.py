"""What Mewtwo actually sends to the API: models, effort levels, fallbacks, skipped calls, write-up evidence.

No network: the Anthropic client is replaced by a recorder that returns an empty tool reply."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from mewtwo import config
from mewtwo.modules.ai.client import AIClient
from mewtwo.modules.ai.prompts import enrichment_user


class _Recorder:
    """Stands in for anthropic.Anthropic: records every request's kwargs."""

    def __init__(self):
        self.calls: list[dict] = []
        reply = SimpleNamespace(content=[], stop_reason="end_turn", usage=None)
        create = lambda **kw: (self.calls.append(kw), reply)[1]  # noqa: E731
        self.messages = SimpleNamespace(create=create)
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=create))


@pytest.fixture
def client(monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith("MEWTWO_EFFORT_") or k in ("MEWTWO_MODEL", "MEWTWO_FAST_MODEL"):
            monkeypatch.delenv(k, raising=False)
    c = AIClient(api_key="test-key")
    c.client = _Recorder()
    return c


def test_no_opus_by_default(client):
    assert client.model == "claude-sonnet-5-5"
    assert client.fast_model == "claude-haiku-5-5"
    assert "opus" not in config.model() and "opus" not in config.fast_model()


def test_bulk_calls_use_haiku_at_low_effort_without_fallbacks(client):
    client.triage_finding("xss", "http://x/?q=1", "evidence")
    client.enrich_finding({"title": "t", "vuln_class": "xss", "url": "http://x"})
    for call in client.client.calls:
        assert call["model"] == "claude-haiku-5-5"
        assert call["output_config"] == {"effort": "low"}
        # Haiku has no server-side refusal fallback; a fallback list would 400
        assert "fallbacks" not in call and "betas" not in call


def test_judgment_calls_use_sonnet_with_fallbacks(client):
    client.analyze_attack_chains([{"id": "a"}, {"id": "b"}])
    client.write_executive_summary("t", [{"title": "x", "severity": "high", "impact": ""}])
    chains, summary = client.client.calls
    assert chains["model"] == summary["model"] == "claude-sonnet-5-5"
    assert chains["output_config"] == {"effort": "high"}
    assert chains["fallbacks"] == "default"
    assert summary["output_config"] == {"effort": "low"}


def test_effort_env_override(client, monkeypatch):
    monkeypatch.setenv("MEWTWO_EFFORT_ATTACK_CHAINS", "xhigh")
    monkeypatch.setenv("MEWTWO_EFFORT_HUNT_TRIAGE", "bogus")  # invalid values fall back to the default
    assert config.effort("attack_chains") == "xhigh"
    assert config.effort("hunt_triage") == "low"
    assert config.effort("unknown_task") is None


def test_empty_recon_makes_no_call(client):
    assert client.analyze_recon([], [], []) == {}
    empty = {"subdomain_count": 0, "url_count": 0, "technologies": [], "js_secret_types": []}
    assert client.expand_attack_surface(empty, []) == {}
    assert client.client.calls == []


def test_writeup_prompt_carries_request_and_response():
    finding = {
        "title": "Reflected XSS", "vuln_class": "xss", "severity": "medium",
        "url": "http://lab/search", "parameter": "q", "description": "",
        "evidence": [
            {"kind": "note", "content": "Request:\nGET /search?q=<svg>"},
            {"kind": "request", "content": "GET /search?q=%3Csvg%20onload%3Dalert(1)%3E HTTP/1.1", "caption": "Request"},
            {"kind": "response", "content": "HTTP/1.1 200 OK\n\n<p><svg onload=alert(1)></p>" + "x" * 9000,
             "caption": "Response"},
            {"kind": "note", "content": "Evidence file: /tmp/ws/evidence/abc.txt"},
        ],
    }
    prompt = enrichment_user(finding)
    assert "GET /search?q=%3Csvg" in prompt
    assert "<svg onload=alert(1)>" in prompt
    assert "Evidence file:" not in prompt
    assert "[... truncated]" in prompt
    assert len(prompt) < 9000  # capped, not the whole 9 KB response


def test_writeup_prompt_without_evidence():
    prompt = enrichment_user({"title": "t", "vuln_class": "xss", "description": "seen by hand"})
    assert "seen by hand" in prompt
    assert "none recorded" in prompt


def test_writeup_prompt_reads_db_rows():
    # `mewtwo findings enrich` passes a storage row, where evidence lives under evidence_json
    row = {"title": "t", "vuln_class": "sqli", "evidence_json": [
        {"kind": "request", "content": "GET /item?id=7' HTTP/1.1", "caption": "Request"}]}
    assert "GET /item?id=7'" in enrichment_user(row)

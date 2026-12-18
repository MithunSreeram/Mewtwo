"""What Mewtwo actually sends to the API: models, effort levels, fallbacks, skipped calls, write-up evidence.

No network: the Anthropic client is replaced by a recorder that returns an empty tool reply."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from mewtwo import config
from mewtwo.modules.ai.client import AIClient
from mewtwo.modules.ai.prompts import enrichment_user

from .test_hunt_lab import hunted  # noqa: F401  (fixture: the local lab, scanned)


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


def test_plan_tests_uses_sonnet_at_medium_effort_with_fallbacks(client):
    client.plan_tests(
        url="http://x/greet", parameters=["name"], title="t", description="",
        baseline="Hello guest", tech_stack=[], max_tests=4,
    )
    (call,) = client.client.calls
    assert call["model"] == "claude-sonnet-5-5"          # judgment tier plans the tests
    assert "opus" not in call["model"]
    assert call["output_config"] == {"effort": "medium"}
    assert call["fallbacks"] == "default"


def test_explore_triage_uses_haiku(client):
    client.triage_finding("AI test: SSTI", "http://x/greet?name={{7*7}}", "proof")
    (call,) = client.client.calls
    assert call["model"] == "claude-haiku-5-5"           # bulk tier confirms the proof
    assert "opus" not in call["model"]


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


# ---------------------------------------------------------------------------
# Declined bulk calls retry on the judgment tier
# ---------------------------------------------------------------------------


class _RefusingHaiku(_Recorder):
    """Haiku declines every request; Sonnet answers with a tool call."""

    def __init__(self):
        super().__init__()

        def create(**kw):
            self.calls.append(kw)
            if kw["model"].startswith("claude-haiku"):
                return SimpleNamespace(content=[], stop_reason="refusal", usage=None)
            block = SimpleNamespace(type="tool_use", input={"is_finding": True, "severity": "high"})
            return SimpleNamespace(content=[block], stop_reason="tool_use", usage=None)

        self.messages = SimpleNamespace(create=create)
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=create))


def test_declined_triage_retries_once_on_sonnet(client):
    client.client = _RefusingHaiku()
    result = client.triage_finding("sqli", "http://x/item?id=1", "SQL syntax error")
    assert result == {"is_finding": True, "severity": "high"}
    models = [c["model"] for c in client.client.calls]
    assert models == ["claude-haiku-5-5", "claude-sonnet-5-5"]
    retry = client.client.calls[1]
    assert retry["fallbacks"] == "default"  # the retry keeps Sonnet's own server-side fallback
    assert retry["output_config"] == {"effort": "low"}  # same task, same effort


def test_sonnet_refusal_is_not_retried(client):
    calls = []

    def refuse(**kw):
        calls.append(kw)
        return SimpleNamespace(content=[], stop_reason="refusal", usage=None)

    client.client.beta = SimpleNamespace(messages=SimpleNamespace(create=refuse))
    assert client.analyze_attack_chains([{"title": "a"}, {"title": "b"}]) == {}
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# Smaller prompts
# ---------------------------------------------------------------------------


def test_recon_prompt_is_compact_and_masks_secrets():
    from mewtwo.modules.ai.prompts import recon_analysis_user

    subs = [{"id": "uuid-1", "target_id": "t", "hostname": "admin.example.test", "is_alive": 1,
             "status_code": 200, "ip_addresses_json": "[]", "sources_json": "[]", "discovered_at": "2026"}]
    techs = [{"id": "uuid-2", "target_id": "t", "name": "nginx", "version": "1.25", "category": "server",
              "host": "admin.example.test", "confidence": 90}]
    secrets = [
        {"id": "uuid-3", "secret_type": "aws_key", "value": "AKIAABCDEFGHIJKLMNOP", "source_url": "http://x/app.js"},
        {"id": "uuid-4", "secret_type": "endpoint", "value": "/api/v2/admin/users", "source_url": "http://x/app.js"},
    ]
    text = recon_analysis_user(subs, techs, secrets)
    assert "admin.example.test" in text and "nginx" in text and "/api/v2/admin/users" in text
    assert "AKIAABCDEFGHIJKLMNOP" not in text and "AKIA..." in text  # raw secrets never go in a prompt
    assert "uuid-" not in text and "discovered_at" not in text  # DB ids and timestamps are dropped
    assert "\n  " not in text  # compact JSON, no indentation


def test_chain_prompt_keeps_the_most_severe_findings():
    from mewtwo.modules.ai.prompts import MAX_CHAIN_FINDINGS, attack_chain_user

    findings = [{"id": f"l{i}", "title": f"low {i}", "severity": "low"} for i in range(60)]
    findings.append({"id": "crit", "title": "critical one", "severity": "critical"})
    text = attack_chain_user(findings)
    assert "critical one" in text
    assert text.count('"severity":"low"') == MAX_CHAIN_FINDINGS - 1
    assert "21 lower-severity findings left out" in text


# ---------------------------------------------------------------------------
# Reports reuse saved write-ups and summaries
# ---------------------------------------------------------------------------


def test_second_report_reuses_saved_writeups(hunted, monkeypatch):  # noqa: F811
    from mewtwo.modules.ai import client as client_mod
    from mewtwo.modules.report.builder import build_report_context

    calls = {"enrich": 0, "summary": 0}

    class FakeAI:
        def __init__(self, *a, **k):
            pass

        def enrich_finding(self, finding, db_path=None):
            calls["enrich"] += 1
            return {"description": "d", "impact": "an attacker can do things",
                    "reproduction_steps": ["send the request"], "remediation": "fix it"}

        def write_executive_summary(self, name, findings):
            calls["summary"] += 1
            return "summary text"

    monkeypatch.setattr(client_mod, "AIClient", FakeAI)
    statuses = ["draft", "confirmed", "reported", "accepted"]
    first = build_report_context(config.db_path(), statuses, use_ai=True)
    n = len(first["findings"])
    assert n > 0 and calls == {"enrich": n, "summary": 1}
    assert first["executive_summary"] == "summary text"

    second = build_report_context(config.db_path(), statuses, use_ai=True)
    assert calls == {"enrich": n, "summary": 1}  # nothing paid for twice
    assert second["executive_summary"] == "summary text"
    assert all(f["impact"] == "an attacker can do things" and f["ai_generated"] for f in second["findings"])

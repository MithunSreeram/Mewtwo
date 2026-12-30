"""Anthropic SDK wrapper — streaming, tool use, workspace context injection."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

import anthropic

from ... import config
from ...utils.console import console
from . import usage as _usage


class AIClient:
    """Thin wrapper around anthropic.Anthropic with workspace-context injection.

    Two model tiers (a cost cascade): ``self.model`` (Sonnet by default) is the judgment-tier model
    used for work that needs reasoning (ideas, report summary, recon/surface analysis, attack chains,
    payloads), and ``self.fast_model`` (Haiku by default) is the bulk-tier model for high-volume
    mechanical calls (hunt triage, finding enrichment). Each task also gets its own effort level
    (see ``config.effort``). Every call's token usage is logged to the active workspace."""

    def __init__(self, api_key: str | None = None, model: str | None = None,
                 fast_model: str | None = None):
        key = api_key or config.anthropic_api_key()
        if not key:
            raise RuntimeError(
                "ANTHROPIC_API_KEY not set. Add it to .env or set the environment variable."
            )
        self.client = anthropic.Anthropic(api_key=key)
        self.model = model or config.model()
        self.fast_model = fast_model or config.fast_model()

    def _log_usage(self, task: str, model: str, usage) -> None:
        _usage.record(config.active_workspace(), task, model, usage)

    @staticmethod
    def _output_config(task: str) -> dict[str, Any]:
        """Request kwargs that set this task's effort level (empty to keep the model default)."""
        level = config.effort(task)
        return {"output_config": {"effort": level}} if level else {}

    @staticmethod
    def _fallback_kwargs(model: str) -> dict[str, Any]:
        """Server-side refusal fallbacks. Haiku has none (a list 400s, "default" does nothing), so skip it there."""
        if model.startswith("claude-haiku"):
            return {}
        return {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}

    # ------------------------------------------------------------------
    # Core completion
    # ------------------------------------------------------------------

    def complete(
        self,
        system: str,
        messages: list[dict],
        tools: list[dict] | None = None,
        max_tokens: int = 4096,
        model: str | None = None,
        task: str = "complete",
    ) -> str:
        """Non-streaming completion. Returns text content."""
        model = model or self.model
        kwargs: dict[str, Any] = dict(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=messages,
            **self._output_config(task),
        )
        if tools:
            kwargs["tools"] = tools
        response = self.client.messages.create(**kwargs)
        self._log_usage(task, model, getattr(response, "usage", None))
        # Handle both text and tool_use blocks
        for block in response.content:
            if block.type == "text":
                return block.text
            if block.type == "tool_use":
                return json.dumps(block.input)
        return ""

    def stream(
        self,
        system: str,
        messages: list[dict],
        max_tokens: int = 4096,
        model: str | None = None,
        task: str = "stream",
    ) -> Iterator[str]:
        """Streaming completion — yields text deltas."""
        model = model or self.model
        with self.client.messages.stream(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=messages,
            **self._output_config(task),
        ) as stream:
            yield from stream.text_stream
            try:
                self._log_usage(task, model, stream.get_final_message().usage)
            except Exception:
                pass

    def complete_with_tool(
        self,
        system: str,
        messages: list[dict],
        tool: dict,
        max_tokens: int = 4096,
        model: str | None = None,
        task: str = "tool",
    ) -> dict:
        """Ask for exactly one call of `tool` and return its input as a dict ({} on refusal or no call).

        Current models reject a forced tool_choice, so the tool is offered with tool_choice=auto and the system
        prompt names it. Server-side refusal fallbacks are on where the model has them: if the model declines,
        the API retries the same request on a fallback model inside the same call. Haiku has no such fallback,
        so when the bulk-tier model declines, the request is sent once more on the judgment-tier model; otherwise
        a declined triage would silently drop a real finding."""
        model = model or self.model
        result = self._tool_call(system, messages, tool, max_tokens, model, task)
        if result is None and model != self.model:
            result = self._tool_call(system, messages, tool, max_tokens, self.model, task)
        return result or {}

    def _tool_call(self, system: str, messages: list[dict], tool: dict, max_tokens: int,
                   model: str, task: str) -> dict | None:
        """One tool-call request. Returns the tool input, {} if no tool was called, or None on a refusal."""
        response = self.client.beta.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=f"{system}\n\nAnswer only by calling the `{tool['name']}` tool exactly once.",
            messages=messages,
            tools=[tool],
            tool_choice={"type": "auto"},
            **self._output_config(task),
            **self._fallback_kwargs(model),
        )
        self._log_usage(task, model, getattr(response, "usage", None))
        if response.stop_reason == "refusal":
            return None
        for block in response.content:
            if block.type == "tool_use":
                return block.input  # type: ignore[return-value]
        return {}

    # ------------------------------------------------------------------
    # Workspace context helpers
    # ------------------------------------------------------------------

    def workspace_context_snippet(self, db_path: Path | None = None) -> str:
        """Build a compact JSON summary of the active workspace for injection."""
        if not db_path or not db_path.exists():
            return ""
        try:
            import sqlite_utils
            from ...db import get_db
            db = get_db(db_path)
            targets = list(db["targets"].rows)
            target = targets[0] if targets else {}
            summary = {
                "target": target.get("name", "unknown"),
                "platform": target.get("platform", ""),
                "subdomains": db["subdomains"].count if "subdomains" in db.table_names() else 0,
                "urls": db["urls"].count if "urls" in db.table_names() else 0,
                "attack_vectors": db["attack_vectors"].count if "attack_vectors" in db.table_names() else 0,
                "findings": db["findings"].count if "findings" in db.table_names() else 0,
            }
            return json.dumps(summary, indent=2)
        except Exception:
            return ""

    # ------------------------------------------------------------------
    # High-level task methods
    # ------------------------------------------------------------------

    def analyze_recon(
        self,
        subdomains: list[dict],
        technologies: list[dict],
        js_secrets: list[dict],
        db_path: Path | None = None,
    ) -> dict:
        """Analyze recon data and return attack vector suggestions ({} with no API call if there is no data)."""
        from .prompts import recon_analysis_system, recon_analysis_user
        from .tools import ATTACK_VECTORS_TOOL

        if not (subdomains or technologies or js_secrets):
            return {}

        system = recon_analysis_system(self.workspace_context_snippet(db_path))
        user_msg = recon_analysis_user(subdomains, technologies, js_secrets)
        return self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=ATTACK_VECTORS_TOOL,
            task="recon_analysis",
        )

    def expand_attack_surface(
        self,
        recon_summary: dict,
        existing_vectors: list[dict],
        db_path: Path | None = None,
    ) -> dict:
        """Expand attack surface beyond deterministic heuristics ({} with no API call if there is no data)."""
        from .prompts import surface_expansion_system, surface_expansion_user
        from .tools import ATTACK_VECTORS_TOOL

        has_recon = any(
            recon_summary.get(k)
            for k in ("subdomain_count", "url_count", "technologies", "js_secret_types")
        )
        if not (has_recon or existing_vectors):
            return {}

        system = surface_expansion_system(self.workspace_context_snippet(db_path))
        user_msg = surface_expansion_user(recon_summary, existing_vectors)
        return self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=ATTACK_VECTORS_TOOL,
            task="surface_expansion",
        )

    def triage_finding(
        self,
        check_name: str,
        vector_url: str,
        evidence: str,
        db_path: Path | None = None,
    ) -> dict:
        """Triage hunt check evidence — is this a real finding?"""
        from .prompts import triage_system, triage_user
        from .tools import TRIAGE_TOOL

        system = triage_system(self.workspace_context_snippet(db_path))
        user_msg = triage_user(check_name, vector_url, evidence)
        return self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=TRIAGE_TOOL,
            model=self.fast_model,
            task="hunt_triage",
        )

    def plan_tests(
        self,
        url: str,
        parameters: list[str],
        title: str,
        description: str,
        baseline: str,
        tech_stack: list[str],
        max_tests: int = 4,
        db_path: Path | None = None,
    ) -> list[dict]:
        """Plan non-destructive PoC tests for one endpoint from the model's own knowledge (judgment tier).

        Returns the raw test dicts; the caller (modules/hunt/explore) validates every one, builds the URL
        itself, and sends each through the scope guard. The model never chooses the URL or host."""
        from .prompts import plan_tests_system, plan_tests_user
        from .tools import PLAN_TESTS_TOOL

        system = plan_tests_system(self.workspace_context_snippet(db_path))
        user_msg = plan_tests_user(url, parameters, title, description, baseline, tech_stack, max_tests)
        result = self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=PLAN_TESTS_TOOL,
            max_tokens=4096,
            task="ai_tests",
        )
        return result.get("tests", [])

    def plan_campaign(
        self,
        vectors: list[dict],
        chain_hints: list[dict],
        tech_stack: list[str],
        max_objectives: int = 20,
        db_path: Path | None = None,
    ) -> list[dict]:
        """Sequence the mapped attack vectors into an ordered objective graph (judgment tier).

        Reasoning only — sends no traffic. Returns the raw objective dicts; the caller (modules/plan)
        validates every one as a DAG and asserts each references a known vector id and carries no URL.
        The model never chooses a URL or host."""
        from .prompts import plan_campaign_system, plan_campaign_user
        from .tools import CAMPAIGN_PLAN_TOOL

        if not vectors:
            return []

        system = plan_campaign_system(self.workspace_context_snippet(db_path))
        user_msg = plan_campaign_user(vectors, chain_hints, tech_stack, max_objectives)
        result = self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=CAMPAIGN_PLAN_TOOL,
            max_tokens=8096,
            task="campaign_plan",
        )
        return result.get("objectives", [])

    def suggest_ideas(self, context: dict, max_ideas: int = 10) -> dict:
        """Ranked hypotheses from stored data only (see modules/ideas/board.analyst_context)."""
        import json as _json

        from .tools import IDEAS_TOOL

        system = (
            "You are a senior bug bounty hunter reviewing another hunter's notes on an authorized, in-scope program. "
            "Suggest specific, testable hypotheses for the hunter to try by hand: broken access control and IDOR "
            "(ID-like params, endpoints only some identities saw), unvisited routes from JS, new attack surface since "
            "the last snapshot, business logic around the endpoints you see. Rank by likely impact and novelty. "
            "Skip anything already in existing_ideas and any vuln class listed in program_ineligible_vulns. "
            "Never suggest attacking hosts that are not in the endpoint list, denial of service, or social engineering."
        )
        user = f"Stored data for this target (JSON):\n{_json.dumps(context, indent=1)[:60000]}\n\nGive up to {max_ideas} ideas."
        return self.complete_with_tool(
            system=system, messages=[{"role": "user", "content": user}], tool=IDEAS_TOOL, task="ideas"
        )

    def generate_payloads(
        self,
        vuln_class: str,
        url: str,
        parameter: str,
        tech_stack: list[str],
    ) -> list[str]:
        """Generate context-aware payloads for a vuln class + endpoint."""
        from .prompts import payload_system, payload_user

        system = payload_system()
        user_msg = payload_user(vuln_class, url, parameter, tech_stack)
        result = self.complete(system=system, messages=[{"role": "user", "content": user_msg}], task="payloads")
        # Extract payloads from numbered/bulleted list
        lines = [l.strip().lstrip("•-*123456789.) ") for l in result.splitlines() if l.strip()]
        return [l for l in lines if l and not l.lower().startswith(("here", "payload", "these"))]

    def enrich_finding(self, finding_dict: dict, db_path: Path | None = None) -> dict:
        """Draft description, impact, reproduction steps, and remediation."""
        from .prompts import enrichment_system, enrichment_user
        from .tools import ENRICHMENT_TOOL

        system = enrichment_system(self.workspace_context_snippet(db_path))
        user_msg = enrichment_user(finding_dict)
        return self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=ENRICHMENT_TOOL,
            max_tokens=8096,
            model=self.fast_model,
            task="finding_enrich",
        )

    def write_executive_summary(self, target_name: str, findings: list[dict]) -> str:
        """Write an executive summary section for the report."""
        from .prompts import exec_summary_system, exec_summary_user

        system = exec_summary_system()
        user_msg = exec_summary_user(target_name, findings)
        return self.complete(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            max_tokens=2048,
            task="report_summary",
        )

    def analyze_attack_chains(
        self,
        findings: list[dict],
        db_path: Path | None = None,
    ) -> dict:
        """Identify chains linking multiple findings into higher-impact attacks."""
        from .prompts import attack_chain_system, attack_chain_user
        from .tools import ATTACK_CHAIN_TOOL

        system = attack_chain_system(self.workspace_context_snippet(db_path))
        user_msg = attack_chain_user(findings)
        return self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=ATTACK_CHAIN_TOOL,
            max_tokens=8096,
            task="attack_chains",
        )

    def generate_personalised_payloads(
        self,
        vuln_class: str,
        url: str,
        parameter: str,
        tech_stack: list[str],
        existing_payloads: list[str] | None = None,
    ) -> list[dict]:
        """Generate context-aware structured payloads for a vuln class + stack."""
        from .prompts import personalised_payload_system, personalised_payload_user
        from .tools import PERSONALISED_PAYLOAD_TOOL

        system = personalised_payload_system()
        user_msg = personalised_payload_user(
            vuln_class, url, parameter, tech_stack, existing_payloads
        )
        result = self.complete_with_tool(
            system=system,
            messages=[{"role": "user", "content": user_msg}],
            tool=PERSONALISED_PAYLOAD_TOOL,
            task="payloads",
        )
        return result.get("payloads", [])

    def ask(self, question: str, context: str = "", stream: bool = False):
        """Free-form question with optional workspace context."""
        from .prompts import ask_system

        system = ask_system(context)
        msgs = [{"role": "user", "content": question}]
        if stream:
            return self.stream(system=system, messages=msgs, task="ask")
        return self.complete(system=system, messages=msgs, task="ask")

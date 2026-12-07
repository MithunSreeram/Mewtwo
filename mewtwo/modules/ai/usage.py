"""AI usage + cost accounting.

Every Anthropic API call Mewtwo makes is recorded, one JSON line per call, in the active
workspace's ``ai_usage.jsonl``. ``mewtwo ai usage`` totals it and estimates cost from the
table below. Prices are USD per 1M tokens and are a convenience estimate, not a bill — the
authoritative numbers live in your Anthropic console.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

# USD per 1M tokens. cache_read is the discounted rate for cached-prefix reads.
# Unknown models fall back to DEFAULT_PRICE (Opus-tier) so an estimate is never silently zero.
PRICING: dict[str, dict[str, float]] = {
    "claude-opus-5-5": {"input": 4.00, "output": 20.00, "cache_read": 0.20},
    "claude-opus-5": {"input": 5.00, "output": 25.00, "cache_read": 0.50},
    "claude-sonnet-5-5": {"input": 2.00, "output": 10.00, "cache_read": 0.10},
    "claude-sonnet-5": {"input": 2.00, "output": 10.00, "cache_read": 0.20},
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50, "cache_read": 0.01},
    "claude-haiku-4-5": {"input": 1.00, "output": 5.00, "cache_read": 0.10},
}
DEFAULT_PRICE = {"input": 4.00, "output": 20.00, "cache_read": 0.20}

USAGE_FILENAME = "ai_usage.jsonl"


def price_for(model: str) -> dict[str, float]:
    return PRICING.get(model, DEFAULT_PRICE)


def cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int = 0,
    cache_creation_tokens: int = 0,
) -> float:
    """Estimate the dollar cost of one call. ``input_tokens`` is the non-cached input count;
    cache writes are billed at 1.25x the base input rate, cache reads at the discounted rate."""
    p = price_for(model)
    return (
        input_tokens * p["input"]
        + cache_creation_tokens * p["input"] * 1.25
        + cache_read_tokens * p["cache_read"]
        + output_tokens * p["output"]
    ) / 1_000_000


@dataclass
class UsageRecord:
    ts: str
    task: str
    model: str
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    cache_creation_tokens: int
    cost_usd: float

    @classmethod
    def from_usage(cls, task: str, model: str, usage) -> UsageRecord:
        """Build from an Anthropic ``response.usage`` object (fields may be absent/None)."""
        def g(name: str) -> int:
            return int(getattr(usage, name, 0) or 0)

        inp = g("input_tokens")
        out = g("output_tokens")
        cread = g("cache_read_input_tokens")
        ccreate = g("cache_creation_input_tokens")
        return cls(
            ts=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            task=task,
            model=model,
            input_tokens=inp,
            output_tokens=out,
            cache_read_tokens=cread,
            cache_creation_tokens=ccreate,
            cost_usd=round(cost_usd(model, inp, out, cread, ccreate), 6),
        )


def record(workspace: Path | None, task: str, model: str, usage) -> None:
    """Append one usage line to the workspace log. Never raises — accounting must not break a hunt."""
    if workspace is None or usage is None:
        return
    try:
        rec = UsageRecord.from_usage(task, model, usage)
        with (workspace / USAGE_FILENAME).open("a") as fh:
            fh.write(json.dumps(rec.__dict__) + "\n")
    except Exception:
        pass


def summarize(workspace: Path) -> dict:
    """Totals from the workspace usage log: overall and broken down by model and by task."""
    path = workspace / USAGE_FILENAME
    overall = {"calls": 0, "input_tokens": 0, "output_tokens": 0,
               "cache_read_tokens": 0, "cost_usd": 0.0}
    by_model: dict[str, dict] = {}
    by_task: dict[str, dict] = {}
    if not path.exists():
        return {"overall": overall, "by_model": by_model, "by_task": by_task}

    def bump(bucket: dict, rec: dict) -> None:
        bucket["calls"] = bucket.get("calls", 0) + 1
        bucket["input_tokens"] = bucket.get("input_tokens", 0) + rec.get("input_tokens", 0)
        bucket["output_tokens"] = bucket.get("output_tokens", 0) + rec.get("output_tokens", 0)
        bucket["cache_read_tokens"] = bucket.get("cache_read_tokens", 0) + rec.get("cache_read_tokens", 0)
        bucket["cost_usd"] = round(bucket.get("cost_usd", 0.0) + rec.get("cost_usd", 0.0), 6)

    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        bump(overall, rec)
        bump(by_model.setdefault(rec.get("model", "?"), {}), rec)
        bump(by_task.setdefault(rec.get("task", "?"), {}), rec)

    return {"overall": overall, "by_model": by_model, "by_task": by_task}

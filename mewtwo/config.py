"""Configuration management — env loading, path resolution, active workspace."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------

def mewtwo_home() -> Path:
    """~/.mewtwo — global config/workspace root."""
    home = Path(os.environ.get("MEWTWO_HOME", Path.home() / ".mewtwo"))
    home.mkdir(parents=True, exist_ok=True)
    return home


def workspaces_dir() -> Path:
    default = mewtwo_home() / "workspaces"
    path = Path(os.environ.get("MEWTWO_WORKSPACES_DIR", default))
    path.mkdir(parents=True, exist_ok=True)
    return path


def workspace_path(slug: str) -> Path:
    return workspaces_dir() / slug


def current_symlink() -> Path:
    return mewtwo_home() / "current"


def active_workspace() -> Path | None:
    link = current_symlink()
    if link.is_symlink():
        target = link.resolve()
        return target if target.exists() else None
    if link.is_file():
        # Windows without Developer Mode can't make symlinks, so the path is kept in a file.
        target = Path(link.read_text(encoding="utf-8").strip())
        return target if target.is_dir() else None
    if link.exists():
        target = link.resolve()
        if target.exists():
            return target
    return None


def set_active_workspace(slug: str) -> Path:
    ws = workspace_path(slug)
    if not ws.exists():
        raise FileNotFoundError(f"Workspace '{slug}' does not exist.")
    link = current_symlink()
    if link.is_symlink() or link.is_file():
        link.unlink()
    try:
        link.symlink_to(ws)
    except OSError:
        # Creating symlinks on Windows needs Developer Mode or admin rights. Without them, write
        # the workspace path to a plain file instead; active_workspace() reads either form.
        link.write_text(str(ws.resolve()), encoding="utf-8")
    return ws


def require_active_workspace() -> Path:
    ws = active_workspace()
    if ws is None:
        raise RuntimeError(
            "No active workspace. Run [bold]mewtwo init <target>[/bold] first."
        )
    return ws


def db_path(ws: Path | None = None) -> Path:
    ws = ws or require_active_workspace()
    return ws / "mewtwo.db"


def reports_dir(ws: Path | None = None) -> Path:
    ws = ws or require_active_workspace()
    d = ws / "reports"
    d.mkdir(exist_ok=True)
    return d


def evidence_dir(ws: Path | None = None) -> Path:
    ws = ws or require_active_workspace()
    d = ws / "evidence"
    d.mkdir(exist_ok=True)
    return d


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def anthropic_api_key() -> str | None:
    return os.environ.get("ANTHROPIC_API_KEY")


def model() -> str:
    """Judgment-tier model: ideas, report summary, recon/surface analysis, attack chains, payloads.

    Defaults to Sonnet 5.5: these calls need reasoning, and Sonnet does them at half Opus's price."""
    return os.environ.get("MEWTWO_MODEL", "claude-sonnet-5-5")


def fast_model() -> str:
    """Bulk-tier model for high-volume mechanical calls (hunt triage, finding enrichment).

    Defaults to Haiku — much cheaper than the judgment model with no quality loss on these
    tasks. Set MEWTWO_FAST_MODEL to the judgment model to disable the cascade."""
    return os.environ.get("MEWTWO_FAST_MODEL", "claude-haiku-5-5")


# Effort per AI task (output_config.effort). It sets how much the model thinks, and thinking is billed
# as output, so it is the biggest cost lever. Mechanical calls run low; reasoning calls stay higher.
# Override one task with MEWTWO_EFFORT_<TASK>, e.g. MEWTWO_EFFORT_ATTACK_CHAINS=xhigh.
EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
DEFAULT_EFFORT = {
    "hunt_triage": "low",         # yes/no on a candidate the check already confirmed
    "finding_enrich": "low",      # write-up from captured evidence
    "report_summary": "low",      # 200-350 words from severity counts
    "recon_analysis": "medium",
    "surface_expansion": "medium",
    "payloads": "medium",
    "ai_tests": "medium",   # plan non-destructive PoC tests from the AI's own knowledge
    "ask": "medium",
    "ideas": "high",
    "attack_chains": "high",      # the one call that has to reason across findings
    "campaign_plan": "high",      # sequence the whole surface into an ordered PoC objective graph
}


def effort(task: str) -> str | None:
    """Effort level for an AI task, or None to leave the model's default."""
    value = os.environ.get(f"MEWTWO_EFFORT_{task.upper()}", "").strip().lower()
    if value in EFFORT_LEVELS:
        return value
    return DEFAULT_EFFORT.get(task)


def pacing() -> bool:
    """Whether adaptive WAF/rate-limit pacing is on (default on).

    Pacing only ever *slows* requests when a target pushes back; it can never send faster than the
    program's rate limit. Set MEWTWO_PACING=0 to turn it off and use the fixed rate limit alone."""
    return os.environ.get("MEWTWO_PACING", "1").strip().lower() not in ("0", "false", "no", "off")


def max_pace_interval() -> float:
    """Ceiling, in seconds, on the gap pacing may open between requests when a target keeps pushing
    back. The gap never drops below the rate limit's own spacing; this only caps how slow it may get
    so a scan still makes progress. Override with MEWTWO_MAX_PACE_INTERVAL."""
    try:
        value = float(os.environ.get("MEWTWO_MAX_PACE_INTERVAL", "30"))
    except ValueError:
        return 30.0
    return value if value > 0 else 30.0


def proxy() -> str | None:
    return os.environ.get("MEWTWO_PROXY")


def timeout() -> int:
    return int(os.environ.get("MEWTWO_TIMEOUT", "30"))


def concurrency() -> int:
    return int(os.environ.get("MEWTWO_CONCURRENCY", "20"))

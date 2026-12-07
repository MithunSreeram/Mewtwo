"""Start screen shown when `mewtwo` is run with no command (and by `mewtwo banner`)."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

# Psychic orb: an original emblem, shaded by character density.
EMBLEM = [
    "        .:-=+**+=-:.        ",
    "     .=*#%@@@@@@@@%#*=.     ",
    "   .+%@@%*=-:..:-=*%@@%+.   ",
    "  =%@@*-.  .:--:.  .-*@@%=  ",
    " +@@#:   =#@@@@#=   :#@@+   ",
    ".%@@-   *@@#==#@@*   -@@%.  ",
    ":@@#   :@@* () *@@:   #@@:  ",
    ".%@@-   *@@#==#@@*   -@@%.  ",
    " +@@#:   =#@@@@#=   :#@@+   ",
    "  =%@@*-.  .:--:.  .-*@@%=  ",
    "   .+%@@%*=-:..:-=*%@@%+.   ",
    "     .=*#%@@@@@@@@%#*=.     ",
    "        .:-=+**+=-:.        ",
]

TITLE = [
    "███╗   ███╗███████╗██╗    ██╗████████╗██╗    ██╗ ██████╗ ",
    "████╗ ████║██╔════╝██║    ██║╚══██╔══╝██║    ██║██╔═══██╗",
    "██╔████╔██║█████╗  ██║ █╗ ██║   ██║   ██║ █╗ ██║██║   ██║",
    "██║╚██╔╝██║██╔══╝  ██║███╗██║   ██║   ██║███╗██║██║   ██║",
    "██║ ╚═╝ ██║███████╗╚███╔███╔╝   ██║   ╚███╔███╔╝╚██████╔╝",
    "╚═╝     ╚═╝╚══════╝ ╚══╝╚══╝    ╚═╝    ╚══╝╚══╝  ╚═════╝ ",
]

PHASES = ["Mewtwo", "Recon", "Surface", "Hunt", "Authz", "Graph", "Auto", "Report"]

_START, _END = (0xB3, 0x88, 0xFF), (0xFF, 0x4F, 0xD8)   # lavender -> psychic pink
_SHADOW = "#5b2a86"
_ORB = {"@": "bold #ff4fd8", "%": "#d46cff", "#": "#b388ff", "*": "#8f6bd8", "+": "#7a52c7",
        "=": "#6a44b0", "(": "bold white", ")": "bold white"}


def _grad(i: int, n: int) -> str:
    t = i / max(n - 1, 1)
    r, g, b = (round(a + (b - a) * t) for a, b in zip(_START, _END))
    return f"#{r:02x}{g:02x}{b:02x}"


def _emblem_line(row: str) -> Text:
    out = Text()
    for ch in row:
        out.append(ch, style=_ORB.get(ch, "#4a3470"))
    return out


def _title_line(row: str) -> Text:
    out = Text()
    for i, ch in enumerate(row):
        out.append(ch, style=f"bold {_grad(i, len(row))}" if ch == "█" else _SHADOW)
    return out


def _status() -> Text:
    """One line like a health check: active workspace + scope guard state. Never fails."""
    out = Text("✓ ", style="bold green")
    try:
        from . import config
        from .db import get_db

        path = config.db_path()
        if not path.exists():
            raise FileNotFoundError
        db = get_db(path)
        targets = list(db["targets"].rows)
        if not targets:
            raise LookupError
        t = targets[0]
        scope_n = db["scope"].count_where("target_id = ?", [t["id"]])
        out.append("Workspace ", style="white").append(t["name"], style="bold #d46cff")
        out.append(f"  scope guard: {scope_n} rule(s)", style="green" if scope_n else "yellow")
        out.append("  ·  autonomous ", style="white")
        out.append("AI ready" if config.anthropic_api_key() else "rule-based (no AI key)",
                    style="green" if config.anthropic_api_key() else "yellow")
    except Exception:
        out = Text("○ ", style="yellow").append("No active workspace", style="white")
        out.append("  →  mewtwo init <target>", style="dim")
    return out


def render(console: Console | None = None, version: str = "") -> None:
    console = console or Console(highlight=False)
    width = console.size.width
    console.print()
    console.print(_status())
    console.print()

    if width >= len(EMBLEM[0]) + len(TITLE[0]) + 4:
        pad = (len(EMBLEM) - len(TITLE)) // 2 - 1          # centre the title beside the orb
        tag_row = pad + len(TITLE) + 1
        for i, row in enumerate(EMBLEM):
            line = _emblem_line(row) + Text("  ")
            if pad <= i < pad + len(TITLE):
                line += _title_line(TITLE[i - pad])
            elif i == tag_row:
                line += Text("  attacker mindset · defender documentation", style="italic #b388ff")
                if version:
                    line += Text(f"   v{version}", style="dim")
            console.print(line)
    elif width >= len(TITLE[0]):
        for row in TITLE:
            console.print(_title_line(row))
        console.print(Text("attacker mindset · defender documentation", style="italic #b388ff"))
    else:
        console.print(Text("MEWTWO", style="bold #ff4fd8") + Text(f"  v{version}", style="dim"))

    rule = "─" * min(width, len(EMBLEM[0]) + len(TITLE[0]) + 2)
    console.print()
    console.print(Text(rule, style=_SHADOW))
    console.print(Text("› ", style="bold #ff4fd8") + Text("mewtwo <command>", style="dim"))
    console.print(Text(rule, style=_SHADOW))
    bar = Text()
    for i, p in enumerate(PHASES):
        if i:
            bar.append(" | ", style=_SHADOW)
        bar.append(p, style="bold #ff4fd8" if i == 0 else "#b388ff")
    console.print(bar)
    console.print(Text("  mewtwo <phase> --help: commands  ·  mewtwo status: progress  ·  mewtwo --help: everything",
                       style="dim"))
    console.print()

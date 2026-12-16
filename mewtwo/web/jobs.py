"""Background job hub for the web UI.

Runs recon / surface / hunt as asyncio tasks and fans progress events out to any connected
WebSocket clients. One job at a time: a second start is rejected while one runs.

The v1 runners report progress by printing to Mewtwo's Rich console (the same lines the CLI
shows). While a job runs, the hub tees that console: each printed line still reaches the
terminal and is also sent to the browser as a ``log`` event.
"""

from __future__ import annotations

import asyncio
import io
import re
from collections.abc import Awaitable, Callable
from typing import Any

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


class _ConsoleTee(io.TextIOBase):
    """File-like object that forwards complete lines to a callback and to the original file."""

    def __init__(self, original, on_line: Callable[[str], None]):
        self._original = original
        self._on_line = on_line
        self._buf = ""

    def write(self, s: str) -> int:
        try:
            self._original.write(s)
        except Exception:
            pass
        self._buf += s
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            line = _ANSI.sub("", line).rstrip()
            if line:
                self._on_line(line)
        return len(s)

    def flush(self) -> None:
        try:
            self._original.flush()
        except Exception:
            pass

    def isatty(self) -> bool:
        return False


class JobHub:
    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue] = set()
        self._task: asyncio.Task | None = None
        self.state: dict[str, Any] = {
            "status": "idle",     # idle | running | error
            "job": None,
            "detail": "",
            "summary": None,
        }

    # -- pub/sub for WebSocket clients --------------------------------------

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        self._subscribers.add(q)
        # Prime the new client with current state so late joiners aren't blank.
        q.put_nowait({"type": "state", **self.state})
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.discard(q)

    def emit(self, event: dict) -> None:
        for q in list(self._subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass

    # -- job lifecycle ------------------------------------------------------

    @property
    def running(self) -> bool:
        return self.state["status"] == "running"

    async def wait(self) -> None:
        """Wait for the current job to finish (used by tests)."""
        if self._task is not None:
            await self._task

    def start(self, name: str, factory: Callable[[Callable[[dict], None]], Awaitable[Any]]) -> None:
        """Start a job. ``factory`` receives a progress callback and returns a coroutine."""
        if self.running:
            raise RuntimeError("A job is already running")
        self.state = {"status": "running", "job": name, "detail": "", "summary": None}
        self.emit({"type": "job_start", "job": name})

        def progress(ev: dict) -> None:
            self.emit({"type": "progress", "job": name, **ev})

        def log(line: str) -> None:
            self.emit({"type": "log", "job": name, "line": line[:2000]})

        async def runner() -> None:
            from ..utils.console import console

            original = console.file
            console.file = _ConsoleTee(original, log)
            try:
                result = await factory(progress)
                self.state = {"status": "idle", "job": name, "detail": "done", "summary": result}
                self.emit({"type": "job_done", "job": name, "summary": result})
            except Exception as e:  # noqa: BLE001 - surface any failure to the UI
                self.state = {"status": "error", "job": name, "detail": str(e), "summary": None}
                self.emit({"type": "job_error", "job": name, "error": str(e)})
            finally:
                console.file = original

        self._task = asyncio.create_task(runner())

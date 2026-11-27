"""Kept for backwards compatibility: every target client now comes from the scope guard."""

from __future__ import annotations

import httpx

from .. import guard


def make_client(
    *,
    headers: dict | None = None,
    proxy: str | None = None,
    timeout: int | None = None,
    follow_redirects: bool = True,
) -> httpx.AsyncClient:
    """Scope-guarded client (proxy comes from MEWTWO_PROXY; see mewtwo.guard)."""
    from .. import config

    return guard.client(headers=headers, timeout=timeout or config.timeout(), follow_redirects=follow_redirects)

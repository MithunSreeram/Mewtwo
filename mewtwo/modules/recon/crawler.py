"""Async BFS web crawler — discovers URLs, forms, and parameters."""

from __future__ import annotations

import asyncio
import re
import uuid
from collections import deque
from urllib.parse import urljoin, urlparse, parse_qs

import httpx

from ...fast import Bank
from ...models.recon import DiscoveredURL
from ...utils.console import console, warn
from ... import guard


_SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3",
    ".css",  # CSS not useful for attack surface
}

_LINK_RE = re.compile(r'href=["\']([^"\'#][^"\']*)["\']', re.I)
_FORM_ACTION_RE = re.compile(r'<form[^>]*action=["\']([^"\']*)["\']', re.I)
_INPUT_RE = re.compile(r'<input[^>]*name=["\']([^"\']+)["\']', re.I)
_INTERESTING_HEADERS = {
    "server", "x-powered-by", "x-frame-options", "content-security-policy",
    "access-control-allow-origin", "x-content-type-options", "strict-transport-security",
}


async def crawl(
    target_id: str,
    seed_url: str,
    depth: int = 3,
    scope_patterns: list[str] | None = None,
    max_urls: int = 500,
    concurrency: int = 15,
    auth: httpx.Auth | None = None,
) -> list[DiscoveredURL]:
    """BFS crawler. Returns DiscoveredURL models.

    Pass ``auth`` (a ``ScopedAuth``) to crawl while logged in, so pages that only exist behind the
    login are discovered. The credentials are host-bound and every request still goes through the
    scope guard."""
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(seed_url, 0)])
    results: list[DiscoveredURL] = []
    sem = asyncio.Semaphore(concurrency)

    async def fetch(url: str, current_depth: int) -> list[tuple[str, int]]:
        async with sem:
            try:
                resp = await http.get(url)
            except Exception:
                return []

            parsed = urlparse(url)
            params = list(parse_qs(parsed.query).keys())
            forms = _extract_forms(resp.text, url)
            interesting = {
                k: v for k, v in resp.headers.items()
                if k.lower() in _INTERESTING_HEADERS
            }

            results.append(DiscoveredURL(
                id=str(uuid.uuid4()),
                target_id=target_id,
                url=url,
                method="GET",
                status_code=resp.status_code,
                content_type=resp.headers.get("content-type", ""),
                parameters=params,
                forms=forms,
                interesting_headers=dict(interesting),
            ))

            if current_depth >= depth:
                return []

            # Extract links for next level
            next_urls: list[tuple[str, int]] = []
            for href in extract_hrefs(resp.text):
                abs_url = _normalize(urljoin(url, href))
                if not abs_url or abs_url in visited:
                    continue
                if not guard.policy().scope.allows(abs_url):
                    continue  # don't even queue it; the guard would block it anyway
                if _skip_url(abs_url):
                    continue
                next_urls.append((abs_url, current_depth + 1))
            return next_urls

    # One client for the whole crawl: connections are reused instead of a new TLS handshake per page.
    async with guard.client(timeout=10, auth=auth) as http:
        await _crawl_loop(queue, visited, results, fetch, max_urls, concurrency)

    console.print(f"  [dim]Crawled {len(results)} URLs[/dim]")
    return results


async def _crawl_loop(queue, visited, results, fetch, max_urls, concurrency) -> None:
    while queue and len(results) < max_urls:
        batch = []
        while queue and len(batch) < concurrency:
            url, depth_level = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            batch.append((url, depth_level))

        if not batch:
            break

        tasks = [fetch(url, d) for url, d in batch]
        for new_links in await asyncio.gather(*tasks):
            for link, d in new_links:
                if link not in visited:
                    queue.append((link, d))


def extract_hrefs(html: str) -> list[str]:
    """Every href value on the page, in order (Rust when installed, else Python)."""
    found = _BANK.scan(html)
    return found[0] if found is not None else _LINK_RE.findall(html)


def _form_parts(html: str) -> list[tuple[str, list[str]]]:
    """(raw action, input names) for each form, before the action is made absolute."""
    forms = _BANK.captures(html, 1)
    if forms is not None:
        out = []
        for groups in forms:
            names = _BANK.captures(groups[0], 2)
            inputs = [g[1] for g in names] if names is not None else _INPUT_RE.findall(groups[0])
            out.append((groups[1], inputs))
        return out
    return [(m.group(1), _INPUT_RE.findall(m.group(0))) for m in FORM_RE.finditer(html)]


def _extract_forms(html: str, base_url: str) -> list[dict]:
    return [
        {"action": urljoin(base_url, action), "inputs": inputs}
        for action, inputs in _form_parts(html)
    ]


FORM_RE = re.compile(r'<form[^>]*action=["\']([^"\']*)["\'][^>]*>(.*?)</form>', re.I | re.S)

# The same patterns, ready to run in Rust (used only when the mewtwo_fast extension is installed).
_BANK = Bank([
    (_LINK_RE.pattern, _LINK_RE.flags & (re.I | re.S)),
    (FORM_RE.pattern, FORM_RE.flags & (re.I | re.S)),
    (_INPUT_RE.pattern, _INPUT_RE.flags & (re.I | re.S)),
])


def _normalize(url: str) -> str | None:
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return None
        # Remove fragment
        return parsed._replace(fragment="").geturl()
    except Exception:
        return None


def _skip_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in _SKIP_EXTENSIONS)

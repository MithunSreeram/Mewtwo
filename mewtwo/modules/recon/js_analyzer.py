"""JavaScript file analysis — extract secrets, API endpoints, and credentials."""

from __future__ import annotations

import asyncio
import re
import uuid
from urllib.parse import urljoin

import httpx

from ... import guard
from ...fast import Bank
from ...models.recon import JSSecret
from ...utils.console import warn


# Secret patterns: (type, regex, confidence)
_SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("api_key", r'(?:api[_-]?key|apikey)["\s]*[:=]["\s]*([A-Za-z0-9_\-]{20,})', "high"),
    ("aws_key", r'AKIA[0-9A-Z]{16}', "high"),
    ("aws_secret", r'(?:aws[_-]?secret|SecretAccessKey)["\s]*[:=]["\s]*([A-Za-z0-9/+=]{40})', "high"),
    ("google_api", r'AIza[0-9A-Za-z_\-]{35}', "high"),
    ("stripe_key", r'(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}', "high"),
    ("jwt", r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', "high"),
    ("private_key", r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----', "high"),
    ("password", r'(?:password|passwd|pwd)["\s]*[:=]["\s]*["\']([^"\']{6,})["\']', "medium"),
    ("token", r'(?:token|bearer|secret)["\s]*[:=]["\s]*["\']([A-Za-z0-9_\-\.]{20,})["\']', "medium"),
    ("endpoint", r'(?:api|endpoint|url|baseUrl)["\s]*[:=]["\s]*["\']([/][^"\']+)["\']', "medium"),
    ("internal_url", r'https?://(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)[^\s"\']+', "high"),
    ("slack_webhook", r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+', "high"),
    ("github_token", r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}', "high"),
    ("mailchimp", r'[0-9a-f]{32}-us[0-9]+', "medium"),
]

# The gap between the call and the path is bounded ({0,200}?, the nearest path first). The old
# unbounded [^;]* took quadratic time on long JavaScript without semicolons: a hostile 104 KB file
# held the scan for seconds. Paths more than 200 characters after the call are no longer reported.
_JS_URL_RE = re.compile(
    r'(?:import|require|fetch|axios|XMLHttpRequest)[^;]{0,200}?["\']([/][^"\'?\s]+)["\']',
    re.I,
)

# The same patterns, ready to run in Rust (used only when the mewtwo_fast extension is installed).
_BANK = Bank([(p, re.I) for _, p, _ in _SECRET_PATTERNS] + [(_JS_URL_RE.pattern, re.I)])

_LINK_RE = re.compile(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', re.I)


async def analyze_js_file(
    target_id: str,
    js_url: str,
    client: httpx.AsyncClient | None = None,
) -> list[JSSecret]:
    """Download and analyze a JS file for secrets and endpoints (reusing ``client`` if given)."""
    try:
        async with guard.shared_client(client, timeout=20) as http:
            resp = await http.get(js_url, timeout=20)
            if resp.status_code != 200:
                return []
            content = resp.text
    except Exception as e:
        warn(f"Failed to fetch JS {js_url}: {e}")
        return []

    return await scan_js_text(target_id, js_url, content)


def raw_matches(content: str) -> tuple[list[tuple[str, str, str]], list[str]]:
    """What the patterns find, before any filtering: (type, value, confidence) for each secret
    pattern in order, and the import/fetch paths.

    Uses the Rust extension when it is installed (it runs in linear time, so hostile JS can't
    stall it) and the Python regexes otherwise. Both give the same lists."""
    found = _BANK.scan(content)
    if found is None:
        found = [
            [m.group(1) if m.lastindex else m.group(0) for m in re.finditer(pattern, content, re.I)]
            for _, pattern, _ in _SECRET_PATTERNS
        ] + [_JS_URL_RE.findall(content)]
    hits = [
        (secret_type, value, confidence)
        for (secret_type, _, confidence), values in zip(_SECRET_PATTERNS, found)
        for value in values
    ]
    return hits, found[-1]


def secrets_from_matches(
    target_id: str, js_url: str, hits: list[tuple[str, str, str]], paths: list[str]
) -> list[JSSecret]:
    """Drop short and repeated values and build the JSSecret rows."""
    secrets: list[JSSecret] = []
    seen_values: set[str] = set()

    def add(secret_type: str, value: str, confidence: str) -> None:
        seen_values.add(value)
        secrets.append(JSSecret(
            id=str(uuid.uuid4()),
            target_id=target_id,
            source_url=js_url,
            secret_type=secret_type,
            value=value[:200],  # Truncate long values
            confidence=confidence,
        ))

    for secret_type, value, confidence in hits:
        if len(value) < 5 or value in seen_values:
            continue
        add(secret_type, value, confidence)
    # Also keep the API paths the JS imports or fetches
    for path in paths:
        if path and len(path) > 2 and path not in seen_values:
            add("endpoint", path, "medium")
    return secrets


async def scan_js_text(target_id: str, js_url: str, content: str) -> list[JSSecret]:
    """Scan one JS file's text. The Rust scan releases the GIL, so it runs in a worker thread
    and the event loop (and the dashboard) keeps going while a big bundle is scanned."""
    if _BANK.usable_for(content) is not None:
        hits, paths = await asyncio.to_thread(raw_matches, content)
    else:
        hits, paths = raw_matches(content)
    return secrets_from_matches(target_id, js_url, hits, paths)


async def find_js_files(base_url: str, html: str) -> list[str]:
    """Extract JS file URLs from an HTML page."""
    js_urls = []
    for match in _LINK_RE.finditer(html):
        src = match.group(1)
        if src.startswith("http"):
            js_urls.append(src)
        else:
            js_urls.append(urljoin(base_url, src))
    return js_urls


async def analyze_page_js(
    target_id: str, page_url: str, client: httpx.AsyncClient | None = None
) -> list[JSSecret]:
    """Fetch a page, find all JS files, analyze each one, all over one client."""
    async with guard.shared_client(client, timeout=20) as http:
        try:
            resp = await http.get(page_url, timeout=15)
            html = resp.text
        except Exception:
            return []

        js_files = await find_js_files(page_url, html)
        all_secrets: list[JSSecret] = []
        for js_url in js_files[:20]:  # Cap at 20 JS files per page
            secrets = await analyze_js_file(target_id, js_url, client=http)
            all_secrets.extend(secrets)
        return all_secrets

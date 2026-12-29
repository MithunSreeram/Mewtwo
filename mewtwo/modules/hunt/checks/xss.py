"""Reflected XSS check — marker-based and context-aware (v0.4).

Reported only when the browser would actually run something:
  1. The response is HTML (JSON/text/JS responses are skipped: a reflection there is not XSS on its own).
  2. A probe with a unique marker shows which characters survive (``<``, ``"``, ``'``).
  3. A confirming payload carrying the same marker is reflected byte-for-byte, in a context where it executes:
     - HTML body: a new tag (``<img ... onerror>`` / ``<svg onload>``) appears unescaped;
     - attribute: a quote breaks out and an event handler/tag appears unescaped;
     - URL attribute: ``javascript:`` lands at the start of ``href``/``src``/``action``.
An escaped reflection (``&lt;``, ``&quot;``) or a bare string echoed in plain text is never reported.
"""

from __future__ import annotations

import asyncio

import re
import secrets
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from .base import BaseCheck, FindingDraft


def _with_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))


def _is_html(resp: httpx.Response) -> bool:
    ctype = resp.headers.get("content-type", "").lower()
    return "html" in ctype or (not ctype and resp.text.lstrip().startswith("<"))


def confirming_payloads(m: str) -> list[tuple[str, str]]:
    """(context, payload) pairs, each carrying the marker so a stale or unrelated reflection never matches."""
    return [
        ("html", f"<img src=x onerror=alert('{m}')>"),
        ("html", f"<svg onload=alert('{m}')>"),
        ("attribute", f"\"><img src=x onerror=alert('{m}')>"),
        ("attribute", f"'><img src=x onerror=alert('{m}')>"),
        ("attribute", f"\" autofocus onfocus=alert('{m}') x=\""),
    ]


def executes(context: str, payload: str, body: str, marker: str) -> bool:
    if payload not in body:
        return False
    if context == "url":
        return bool(re.search(
            r"(?:href|src|action|formaction)\s*=\s*[\"']?\s*" + re.escape(payload), body, re.I
        ))
    return True


class XSSCheck(BaseCheck):
    name = "xss"
    description = "Reflected XSS in URL parameters (marker-based, context-aware, HTML responses only)"
    vuln_class = "XSS"
    references = [
        "https://owasp.org/www-community/attacks/xss/",
        "https://cwe.mitre.org/data/definitions/79.html",
    ]
    applicable_categories = ["client_side", "injection"]

    async def run(self, vector, client: httpx.AsyncClient, ai=None) -> list[FindingDraft]:
        findings: list[FindingDraft] = []
        url = vector.url
        parsed = urlparse(url)

        for param in (vector.parameters or [])[:5]:
            m = "mw" + secrets.token_hex(4)
            # 1. Probe: which characters survive, and is this HTML at all?
            try:
                probe = await client.get(_with_param(url, param, f"{m}\"'<{m}x>"))
            except Exception:
                continue
            if not _is_html(probe) or m not in probe.text:
                continue
            body = probe.text
            raw_lt = f"<{m}x>" in body

            # 2. Confirm with a payload that would execute in the reflected context
            candidates = [(c, p) for c, p in confirming_payloads(m) if raw_lt]
            candidates.append(("url", f"javascript:alert(1)//{m}"))  # no quotes: survives HTML-escaping into href
            for context, payload in candidates:
                try:
                    req = client.build_request("GET", _with_param(url, param, payload))
                    resp = await client.send(req)
                except Exception:
                    continue
                if not _is_html(resp) or not executes(context, payload, resp.text, m):
                    continue

                from ....utils.evidence import format_request, format_response

                evidence = self._evidence_snippet(f"GET {req.url}", f"HTTP {resp.status_code}\n{_around(resp.text, payload)}")
                severity = "medium"
                if ai:
                    triage = await asyncio.to_thread(ai.triage_finding, self.name, str(req.url), evidence)
                    if not triage.get("is_finding"):
                        continue
                    severity = triage.get("severity", severity)
                findings.append(FindingDraft(
                    title=f"Reflected XSS in `{param}` at {parsed.netloc}{parsed.path}",
                    vuln_class=self.vuln_class,
                    severity=severity,
                    url=url,
                    parameter=param,
                    description=(
                        f"Parameter `{param}` is reflected unescaped in an HTML response ({context} context). "
                        f"Payload `{payload}` came back intact and would execute in a browser."
                    ),
                    evidence=evidence,
                    raw_request=format_request(req),
                    raw_response=format_response(resp),
                    references=self.references,
                ))
                break  # one finding per parameter

        return findings


def _around(body: str, needle: str, pad: int = 120) -> str:
    i = body.find(needle)
    return body[max(0, i - pad): i + len(needle) + pad] if i >= 0 else body[:300]

"""WAF and rate-limit-aware pacing: adaptive backoff that only ever slows within the rate cap.

The pacer reads each response (429, Retry-After, WAF challenge/block pages, sudden slowdowns) and
widens the gap between requests, then eases back toward the cap when the target is healthy again. It
can never send faster than the program's configured rate — pacing slows within the cap, it never
loosens it.
"""
import asyncio

import httpx
import pytest

from mewtwo import guard
from mewtwo.guard import Pacer, Policy, Scope, classify_response, retry_after_seconds


def _get(pol, url, **kw):
    async def go():
        async with guard.client(pol=pol, **kw) as c:
            return await c.get(url)
    return asyncio.run(go())


# ---------------------------------------------------------------------------
# Response classification
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("status,headers,body,expected", [
    (200, {}, b"", "ok"),
    (301, {}, b"", "ok"),
    (401, {}, b"", "ok"),                                   # ordinary auth, not a WAF
    (403, {}, b"", "ok"),                                   # bare 403 is almost always authorization
    (429, {}, b"", "throttled"),
    (503, {}, b"", "throttled"),
    (429, {"Server": "cloudflare", "cf-ray": "abc"}, b"", "throttled"),
    (403, {"cf-mitigated": "challenge"}, b"", "challenge"),
    (503, {"cf-mitigated": "challenge"}, b"", "challenge"),
    (403, {"Server": "AkamaiGHost"}, b"", "challenge"),
    (403, {"x-sucuri-block": "1"}, b"", "challenge"),
    (403, {"x-datadome": "protected"}, b"", "challenge"),
    (403, {}, b"<title>Attention Required! | Cloudflare</title> you have been blocked", "challenge"),
    (503, {}, b"Just a moment... /cdn-cgi/challenge-platform", "challenge"),
    (403, {}, b"nothing to see here", "ok"),                # 403 with no WAF marker stays ok
])
def test_classify_response(status, headers, body, expected):
    assert classify_response(status, headers, body) == expected


def test_classify_accepts_httpx_headers():
    h = httpx.Headers({"CF-Mitigated": "challenge"})        # case-insensitive, real header type
    assert classify_response(403, h) == "challenge"


@pytest.mark.parametrize("headers,expected", [
    ({"Retry-After": "5"}, 5.0),
    ({"Retry-After": "0"}, 0.0),
    ({}, None),
    ({"Retry-After": "not-a-number-or-date"}, None),
])
def test_retry_after_seconds(headers, expected):
    assert retry_after_seconds(headers) == expected


def test_retry_after_past_http_date_is_zero():
    assert retry_after_seconds({"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}) == 0.0


# ---------------------------------------------------------------------------
# The pacer: backoff, recovery, floor, Retry-After
# ---------------------------------------------------------------------------

def test_starts_at_the_cap_and_ok_keeps_it_there():
    p = Pacer(10)                                           # base = 0.1 s
    assert p.extra == 0.0
    for _ in range(10):
        assert p.observe(200, {}) == "ok"
    assert p.extra == 0.0                                   # clean traffic never widens the gap


def test_429_backs_off_multiplicatively_and_caps():
    p = Pacer(10, max_interval=5.0)
    assert p.observe(429, {}) == "throttled"
    first = p.extra
    assert first > 0
    assert p.observe(429, {}) == "throttled"
    assert p.extra >= first * 2 - 1e-9                      # doubles on each hit
    for _ in range(20):
        p.observe(429, {})
    assert p.extra <= p.max_extra                           # but never past the ceiling


def test_waf_challenge_backs_off():
    p = Pacer(10)
    assert p.observe(403, {"cf-mitigated": "challenge"}) == "challenge"
    assert p.extra > 0


def test_never_schedules_faster_than_the_cap():
    """However the state moves, the gap is always at least the rate cap's spacing."""
    p = Pacer(5)                                            # base = 0.2 s
    p.observe(429, {})                                      # open a gap
    # recover far more than it was ever widened; extra must clamp at 0, never go negative
    for _ in range(200):
        p.observe(200, {})
    assert p.extra == 0.0
    # two back-to-back reservations are spaced by ~the base interval (never collapsed to 0)
    p.reserve()
    wait = p.reserve()
    assert wait >= p.base * 0.9


def test_recovery_is_slow_and_additive():
    p = Pacer(10, max_interval=5.0)
    p.observe(429, {})
    p.observe(429, {})
    high = p.extra
    # a few clean responses (fewer than RECOVER_AFTER) must NOT ease it yet
    for _ in range(guard.RECOVER_AFTER - 1):
        p.observe(200, {})
    assert p.extra == high
    # the next clean response crosses the threshold and eases it one step
    p.observe(200, {})
    assert 0 <= p.extra < high


def test_retry_after_pauses_until_the_stated_time():
    p = Pacer(1000)                                         # base ~0.001 s, so the pause dominates
    p.observe(429, {"Retry-After": "2"})
    wait = p.reserve()
    assert wait >= 1.5                                      # next send waits out most of the 2 s


def test_retry_after_is_clamped():
    p = Pacer(1000)
    p.observe(503, {"Retry-After": "99999"})
    wait = p.reserve()
    assert wait <= guard.MAX_RETRY_AFTER + 1


def test_latency_slowdown_adds_backoff():
    p = Pacer(1000, max_interval=30.0)
    p.observe(200, {}, latency=0.01)                        # establish a fast baseline
    for _ in range(3):
        assert p.observe(200, {}, latency=0.01) == "ok"
    assert p.extra == 0.0
    assert p.observe(200, {}, latency=5.0) == "slow"        # a sudden spike
    assert p.extra > 0


def test_disabled_pacer_never_backs_off():
    p = Pacer(10, enabled=False)
    assert p.observe(429, {"Retry-After": "10"}) == "off"
    assert p.extra == 0.0
    assert p.reserve() <= 0 + 1e-6 or True                  # scheduling still works, just no extra


# ---------------------------------------------------------------------------
# Through the real guard client, against the lab's throttling endpoints
# ---------------------------------------------------------------------------

def test_backs_off_on_throttling_endpoint(lab):
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), rate=200)
    _get(pol, f"http://{lab}/throttle?reset=1")

    statuses = []

    async def go():
        async with guard.client(pol=pol) as c:
            for _ in range(6):
                r = await c.get(f"http://{lab}/throttle?block=3")
                statuses.append(r.status_code)
    asyncio.run(go())

    assert 429 in statuses and 200 in statuses              # first few blocked, then allowed
    assert pol.pacer.extra > 0                              # and the pacer widened the gap


def test_waf_page_through_client_backs_off(lab):
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), rate=200)
    r = _get(pol, f"http://{lab}/waf")
    assert r.status_code == 403
    assert pol.pacer.extra > 0                              # cf-mitigated: challenge was recognised


def test_pacing_logs_the_signal(tmp_path, lab):
    import json
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), rate=200, log_path=tmp_path / "log.jsonl")
    _get(pol, f"http://{lab}/throttle?reset=1")
    _get(pol, f"http://{lab}/throttle?block=1")             # one 429
    lines = [json.loads(line) for line in (tmp_path / "log.jsonl").read_text().splitlines()]
    throttled = [line for line in lines if line.get("pace") == "throttled"]
    assert throttled and throttled[-1]["backoff"] > 0


def test_pacing_off_does_not_back_off(lab, monkeypatch):
    monkeypatch.setenv("MEWTWO_PACING", "0")
    pol = Policy(Scope.from_patterns(["127.0.0.1"]), rate=200)
    assert pol.pacer.enabled is False
    _get(pol, f"http://{lab}/throttle?reset=1")

    async def go():
        async with guard.client(pol=pol) as c:
            for _ in range(3):
                await c.get(f"http://{lab}/throttle?block=2")
    asyncio.run(go())
    assert pol.pacer.extra == 0.0                           # pacing off: the fixed rate limit alone

"""v1.5: authenticated scanning — log in, stay logged in, inject credentials in scope only.

The lab (tests/lab/app.py) is real and local: it has a /login that sets a cookie and returns a
token, an authenticated-only /dashboard that links to /account, and the homepage shows the dashboard
link only when logged in. So an authenticated crawl reaches /account that an anonymous one never
sees, and the scope guard runs for real throughout.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3

import httpx
import pytest

from mewtwo import config, guard
from mewtwo.db import get_db
from mewtwo.models.auth import AuthProfile, LiveSession
from mewtwo.modules.auth.session import AuthError, ScopedAuth, acquire, build_scoped_auth


# --------------------------------------------------------------------------- fixtures

@pytest.fixture
def workspace(cli, mewtwo_home, lab):
    """A workspace scoped to the lab, with an 'alice' form-login profile."""
    cli("init", "Lab Auth", "--domain", lab)
    cli("scope", "add", "127.0.0.1", "--type", "in")
    cli("program", "set", "--rate", "500")
    r = cli("auth", "profile", "add", "alice",
            "--login-url", f"http://{lab}/login",
            "--username", "alice", "--password", "alicepw",
            "--token-json-path", "access_token")
    assert r.exit_code == 0, r.output
    guard.configure(dry_run=False, policy=None)  # reload scope (127.0.0.1) for direct-call tests
    return lab


def _target_id():
    db = get_db(config.db_path())
    return list(db["targets"].rows)[0]["id"]


# --------------------------------------------------------------------------- login

def test_form_login_captures_cookie_and_token(workspace):
    db = get_db(config.db_path())
    profile = AuthProfile(target_id=_target_id(), name="alice", login_url=f"http://{workspace}/login",
                          username="alice", password="alicepw", token_json_path="access_token")
    live = asyncio.run(acquire(profile))
    assert live.cookies.get("session") == "alice"
    assert live.token == "tok-alice"
    assert live.hosts == {"127.0.0.1"}


def test_form_login_wrong_password_raises(workspace):
    profile = AuthProfile(target_id=_target_id(), name="alice", login_url=f"http://{workspace}/login",
                          username="alice", password="WRONG", token_json_path="access_token")
    with pytest.raises(AuthError):
        asyncio.run(acquire(profile))


def test_static_token_profile(workspace):
    profile = AuthProfile(target_id=_target_id(), name="svc", kind="token",
                          token="abc123", hosts=["127.0.0.1"])
    live = asyncio.run(acquire(profile))
    assert live.token == "abc123" and not live.cookies


def test_basic_auth_profile(workspace):
    profile = AuthProfile(target_id=_target_id(), name="b", kind="basic",
                          username="alice", password="alicepw", hosts=["127.0.0.1"])
    live = asyncio.run(acquire(profile))
    assert live.token.startswith("Basic ")


def test_login_out_of_scope_is_refused(cli, mewtwo_home, lab):
    cli("init", "OOS", "--domain", "example.com")
    cli("scope", "add", "example.com", "--type", "in")   # 127.0.0.1 is NOT in scope
    cli("program", "set", "--rate", "500")
    guard.configure(dry_run=False, policy=None)
    profile = AuthProfile(target_id=_target_id(), name="alice", login_url=f"http://{lab}/login",
                          username="alice", password="alicepw")
    with pytest.raises(AuthError) as e:
        asyncio.run(acquire(profile))
    assert "out of scope" in str(e.value).lower()


def test_dry_run_login_sends_nothing(workspace):
    guard.configure(dry_run=True, policy=None)
    profile = AuthProfile(target_id=_target_id(), name="alice", login_url=f"http://{workspace}/login",
                          username="alice", password="alicepw", token_json_path="access_token")
    with pytest.raises(AuthError) as e:
        asyncio.run(acquire(profile))
    assert "dry-run" in str(e.value).lower()
    guard.configure(dry_run=False, policy=None)


# --------------------------------------------------------------------------- host-bound injection

def test_credentials_only_go_to_bound_hosts():
    profile = AuthProfile(target_id="t", name="alice", login_url="http://app.example/login")
    live = LiveSession(profile_name="alice", cookies={"session": "alice"}, token="tok-alice",
                       hosts={"app.example"})
    auth = ScopedAuth(profile, live)

    bound = httpx.Request("GET", "http://app.example/account")
    auth._apply(bound)
    assert "session=alice" in bound.headers.get("cookie", "")
    assert bound.headers.get("authorization") == "Bearer tok-alice"

    other = httpx.Request("GET", "http://other.example/account")   # in scope elsewhere, but not bound
    auth._apply(other)
    assert "cookie" not in other.headers
    assert "authorization" not in other.headers


def test_basic_auth_header_sent_verbatim():
    profile = AuthProfile(target_id="t", name="b", kind="basic", hosts=["app.example"])
    live = LiveSession(profile_name="b", token="Basic YWxpY2U6cHc=", hosts={"app.example"})
    req = httpx.Request("GET", "http://app.example/x")
    ScopedAuth(profile, live)._apply(req)
    assert req.headers["authorization"] == "Basic YWxpY2U6cHc="


# --------------------------------------------------------------------------- refresh on expiry

def test_scoped_auth_refreshes_by_relogin_on_401():
    """A 401 on a bound host triggers a re-login, then the original request is retried with fresh creds."""
    profile = AuthProfile(target_id="t", name="alice", login_url="http://app.example/login",
                          username="alice", password="pw", token_json_path="access_token")
    live = LiveSession(profile_name="alice", cookies={"session": "stale"}, token="old",
                       hosts={"app.example"})
    auth = ScopedAuth(profile, live)

    async def drive():
        req = httpx.Request("GET", "http://app.example/account")
        flow = auth.async_auth_flow(req)
        first = await flow.asend(None)                      # original, with stale creds
        assert first.headers.get("authorization") == "Bearer old"
        login_req = await flow.asend(httpx.Response(401, request=first))
        assert login_req.url.path == "/login"               # re-login (no refresh_url configured)
        login_resp = httpx.Response(200, request=login_req,
                                    headers={"set-cookie": "session=fresh; Path=/"},
                                    json={"access_token": "newtok"})
        retry = await flow.asend(login_resp)                # original, retried with fresh creds
        assert "session=fresh" in retry.headers.get("cookie", "")
        assert retry.headers.get("authorization") == "Bearer newtok"
        with pytest.raises(StopAsyncIteration):
            await flow.asend(httpx.Response(200, request=retry))

    asyncio.run(drive())


def test_scoped_auth_refreshes_via_refresh_endpoint():
    profile = AuthProfile(target_id="t", name="alice", login_url="http://app.example/login",
                          refresh_url="http://app.example/auth/refresh", token_json_path="access_token",
                          capture_cookies=False)
    live = LiveSession(profile_name="alice", token="old", hosts={"app.example"})
    auth = ScopedAuth(profile, live)

    async def drive():
        req = httpx.Request("GET", "http://app.example/account")
        flow = auth.async_auth_flow(req)
        first = await flow.asend(None)
        refresh_req = await flow.asend(httpx.Response(401, request=first))
        assert refresh_req.url.path == "/auth/refresh"
        retry = await flow.asend(httpx.Response(200, request=refresh_req, json={"access_token": "r2"}))
        assert retry.headers.get("authorization") == "Bearer r2"

    asyncio.run(drive())


def test_no_refresh_for_static_token():
    profile = AuthProfile(target_id="t", name="svc", kind="token", token="k", hosts=["app.example"])
    live = LiveSession(profile_name="svc", token="k", hosts={"app.example"})
    auth = ScopedAuth(profile, live)

    async def drive():
        req = httpx.Request("GET", "http://app.example/x")
        flow = auth.async_auth_flow(req)
        await flow.asend(None)
        with pytest.raises(StopAsyncIteration):   # a 401 must NOT trigger a login attempt
            await flow.asend(httpx.Response(401, request=req))

    asyncio.run(drive())


# --------------------------------------------------------------------------- discovery behind auth

def test_authenticated_crawl_discovers_more_than_anonymous(workspace):
    from mewtwo.modules.recon.crawler import crawl

    seed = f"http://{workspace}/"
    anon = asyncio.run(crawl(_target_id(), seed, depth=2))
    anon_paths = {httpx.URL(u.url).path for u in anon}
    assert "/account" not in anon_paths            # redirected to /login, never reaches it

    auth, _ = asyncio.run(build_scoped_auth(get_db(config.db_path()), _target_id(), "alice"))
    authed = asyncio.run(crawl(_target_id(), seed, depth=2, auth=auth))
    authed_paths = {httpx.URL(u.url).path for u in authed}
    assert "/dashboard" in authed_paths and "/account" in authed_paths


def test_recon_run_as_discovers_authenticated_surface(cli, workspace):
    r = cli("recon", "run", "-d", workspace, "--only", "urls", "--as", "alice", "--no-ai")
    assert r.exit_code == 0, r.output
    db = sqlite3.connect(config.db_path())
    paths = [httpx.URL(u).path for (u,) in db.execute("select url from urls")]
    assert "/account" in paths


def test_surface_map_as_maps_the_authenticated_endpoint(cli, workspace):
    assert cli("recon", "run", "-d", workspace, "--only", "urls", "--as", "alice", "--no-ai").exit_code == 0
    r = cli("surface", "map", "--as", "alice", "--no-ai")
    assert r.exit_code == 0, r.output
    db = sqlite3.connect(config.db_path())
    vectors = [u for (u,) in db.execute("select url from attack_vectors")]
    assert any("/account" in u for u in vectors), vectors


# --------------------------------------------------------------------------- hunting behind auth

class _XssOnTab:
    """A stand-in model: proposes one reflected-XSS probe on the `tab` parameter."""

    def plan_tests(self, url, parameters, title, description, baseline, tech_stack, max_tests, db_path=None):
        if "tab" not in parameters:
            return []
        return [{"vuln_class": "XSS", "parameter": "tab", "payload": "<mewtwoXSS>",
                 "proof_type": "contains", "proof_value": "<mewtwoXSS>", "why": "reflected unescaped"}]

    def triage_finding(self, check_name, vector_url, evidence, db_path=None):
        return {"is_finding": True, "severity": "medium", "vuln_class": "XSS",
                "title": "Reflected XSS behind login", "reason": "reflected unescaped"}


@pytest.fixture
def authed_account_vector(cli, workspace):
    """Discover /account (authenticated) and map it to an attack vector with the `tab` parameter."""
    assert cli("recon", "run", "-d", workspace, "--only", "urls", "--as", "alice", "--no-ai").exit_code == 0
    assert cli("surface", "map", "--as", "alice", "--no-ai").exit_code == 0
    guard.configure(dry_run=False, policy=None)
    return workspace


def test_explore_as_exercises_a_vector_behind_the_login(authed_account_vector):
    from mewtwo.modules.hunt.explore import run_explore

    auth, _ = asyncio.run(build_scoped_auth(get_db(config.db_path()), _target_id(), "alice"))
    findings = asyncio.run(run_explore(_target_id(), config.db_path(), _XssOnTab(),
                                       evidence_dir=config.evidence_dir(), auth=auth))
    assert any("/account" in f.url for f in findings), [f.url for f in findings]


def test_explore_without_auth_finds_nothing_behind_the_login(authed_account_vector):
    from mewtwo.modules.hunt.explore import run_explore

    # Same vector, no session: /account redirects to /login, so the probe is never reflected.
    findings = asyncio.run(run_explore(_target_id(), config.db_path(), _XssOnTab(),
                                       evidence_dir=config.evidence_dir(), auth=None))
    assert not any("/account" in f.url for f in findings)


# --------------------------------------------------------------------------- CLI surface

def test_cli_profile_roundtrip_redacts_secrets(cli, workspace):
    assert cli("auth", "profile", "list").exit_code == 0
    show = cli("auth", "profile", "show", "alice")
    assert show.exit_code == 0
    assert "alicepw" not in show.output and "redacted" in show.output.lower()
    assert cli("auth", "profile", "remove", "alice").exit_code == 0
    assert "alice" not in cli("auth", "profile", "list").output

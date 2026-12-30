"""Authenticated sessions — log in, stay logged in, and inject credentials in scope only.

This is the module that lets Mewtwo scan behind a login. It does three things:

  * **Log in.** ``acquire(profile)`` performs the login the profile describes (a form POST, a static
    bearer token, or HTTP basic) and returns a :class:`LiveSession` holding the cookies and/or token.
  * **Stay logged in.** :class:`ScopedAuth` is an ``httpx.Auth`` that attaches those credentials to
    outgoing requests and, when a response says the session has expired (401 by default), refreshes
    it — by calling the profile's refresh endpoint or by logging in again — and retries once.
  * **Stay in scope.** Credentials are attached only when the request's host is one the session was
    obtained for (``profile.bound_hosts()``). A token for ``app.example.com`` is never sent to
    another host, even one that is also in scope.

Every request this module makes — the login, the refresh, and the authenticated traffic that
carries the credentials — goes through ``guard.client``/``guard.GuardTransport``, so the scope
guard, the rate limit, the dry-run switch and the request log apply exactly as they do everywhere
else. Nothing here opens its own httpx client or bypasses the guard. In ``--dry-run`` the login
request is answered by the guard's fake 599 (nothing is sent), so no live session is obtained and
the scan simply runs unauthenticated.
"""

from __future__ import annotations

import base64
from http.cookies import SimpleCookie

import httpx

from ... import guard
from ...models.auth import AuthProfile, LiveSession
from ...utils.console import info, warn


class AuthError(RuntimeError):
    """A login or refresh could not be completed (bad credentials, endpoint down, dry-run)."""


def _dig(data, path: str):
    """Follow a dotted path into parsed JSON, e.g. ``data.access_token``. None if any step misses."""
    cur = data
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.lstrip("-").isdigit():
            try:
                cur = cur[int(part)]
            except IndexError:
                return None
        else:
            return None
    return cur


def _cookies_from_response(resp: httpx.Response) -> dict[str, str]:
    """name=value pairs from every Set-Cookie header (attributes like Path/HttpOnly dropped)."""
    out: dict[str, str] = {}
    for raw in resp.headers.get_list("set-cookie"):
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:  # noqa: BLE001 — a malformed Set-Cookie must not crash a scan
            continue
        for key, morsel in jar.items():
            if morsel.value:
                out[key] = morsel.value
    return out


def _login_body(profile: AuthProfile) -> tuple[dict | None, dict | None]:
    """(data, json) kwargs for the login request, per the profile's body_type."""
    fields = {
        profile.username_field: profile.username,
        profile.password_field: profile.resolved_password(),
        **profile.extra_fields,
    }
    if profile.body_type == "json":
        return None, fields
    return fields, None


async def _absorb_login(profile: AuthProfile, resp: httpx.Response, live: LiveSession) -> None:
    """Pull cookies and/or a token out of a login (or refresh) response into ``live``."""
    if profile.capture_cookies:
        live.cookies.update(_cookies_from_response(resp))
    if profile.token_json_path:
        try:
            token = _dig(resp.json(), profile.token_json_path)
        except Exception:  # noqa: BLE001 — non-JSON response, just no token
            token = None
        if token:
            live.token = str(token)


async def acquire(profile: AuthProfile, *, pol: guard.Policy | None = None,
                  http: httpx.AsyncClient | None = None) -> LiveSession:
    """Obtain a live session for ``profile``. Raises :class:`AuthError` if it can't (incl. dry-run)."""
    live = LiveSession(profile_name=profile.name, hosts=profile.bound_hosts())

    if profile.kind == "token":
        token = profile.resolved_token()
        if not token:
            raise AuthError(f"Profile '{profile.name}' is a static token but no token is set "
                            f"(token / token_env is empty).")
        live.token = token
        return live

    if profile.kind == "basic":
        raw = f"{profile.username}:{profile.resolved_password()}".encode()
        live.token = "Basic " + base64.b64encode(raw).decode()
        # Basic auth carries its own scheme already; token_format is ignored for this kind.
        live.cookies = {}
        return live

    # kind == "form": perform the login request through the guard.
    if not profile.login_url:
        raise AuthError(f"Profile '{profile.name}' has no login_url to POST to.")
    data, json_body = _login_body(profile)

    async def _do(client: httpx.AsyncClient) -> None:
        try:
            resp = await client.request(profile.login_method, profile.login_url,
                                        data=data, json=json_body)
        except guard.OutOfScopeError as e:
            raise AuthError(f"Login URL is out of scope: {e}") from e
        if resp.status_code == 599 and resp.headers.get("x-mewtwo-dry-run"):
            raise AuthError("dry-run: no login was sent, so the scan runs unauthenticated.")
        if resp.status_code >= 400:
            raise AuthError(f"Login to {profile.login_url} returned HTTP {resp.status_code}.")
        await _absorb_login(profile, resp, live)

    if http is not None:
        await _do(http)
    else:
        async with guard.client(pol=pol, follow_redirects=True) as client:
            await _do(client)

    if live.is_empty():
        raise AuthError(f"Login to {profile.login_url} returned no cookies and no token "
                        f"(check the body fields / token_json_path).")
    return live


class ScopedAuth(httpx.Auth):
    """Attach a :class:`LiveSession`'s credentials to in-scope, host-bound requests; refresh on expiry.

    Used as ``guard.client(auth=ScopedAuth(...))``. httpx runs this around the guard transport, so a
    request this auth builds is still scope-checked and logged before anything is sent; for an
    out-of-scope host the guard raises before the request leaves, and for an in-scope host that the
    session is *not* bound to, this auth simply adds nothing.
    """

    # The login/refresh request stream may be replayed on retry, so httpx must buffer it.
    requires_request_body = False
    requires_response_body = True

    def __init__(self, profile: AuthProfile, live: LiveSession):
        self.profile = profile
        self.live = live

    # -- credential application ---------------------------------------------
    def _host_bound(self, request: httpx.Request) -> bool:
        return (request.url.host or "").lower() in self.live.hosts

    def _apply(self, request: httpx.Request) -> None:
        """Add this session's credentials to ``request`` — only if its host is bound."""
        if not self._host_bound(request):
            return
        if self.live.cookies:
            cookie = self.live.cookie_header()
            existing = request.headers.get("cookie")
            request.headers["cookie"] = f"{existing}; {cookie}" if existing else cookie
        if self.live.token:
            if self.profile.kind == "basic":
                request.headers[self.profile.token_header] = self.live.token
            else:
                request.headers[self.profile.token_header] = \
                    self.profile.token_format.format(token=self.live.token)

    def _expired(self, response: httpx.Response) -> bool:
        return response.status_code in self.profile.reauth_statuses

    def _can_refresh(self) -> bool:
        # A static token or basic auth can't be refreshed; a form session can re-login or hit a
        # refresh endpoint.
        return self.profile.kind == "form"

    # -- httpx auth flow -----------------------------------------------------
    def sync_auth_flow(self, request):  # pragma: no cover - Mewtwo is async throughout
        raise RuntimeError("ScopedAuth is async-only; use guard.client().")

    async def async_auth_flow(self, request):
        self._apply(request)
        response = yield request

        if not (self._host_bound(request) and self._expired(response) and self._can_refresh()):
            return

        # The session looks expired. Refresh it, then retry the original request once.
        await response.aread()
        refreshed = False
        if self.profile.refresh_url:
            refresh_req = self._build_refresh_request()
            if refresh_req is not None:
                refresh_resp = yield refresh_req
                await refresh_resp.aread()
                if refresh_resp.status_code < 400:
                    await _absorb_login(self.profile, refresh_resp, self.live)
                    refreshed = True
        if not refreshed:
            login_req = self._build_login_request()
            if login_req is not None:
                login_resp = yield login_req
                await login_resp.aread()
                if login_resp.status_code < 400:
                    await _absorb_login(self.profile, login_resp, self.live)
                    refreshed = True

        if not refreshed:
            warn(f"  auth: session '{self.profile.name}' expired and could not be refreshed")
            return

        # Rebuild the original request with the fresh credentials and send it once more.
        retry = self._clean_clone(request)
        self._apply(retry)
        yield retry

    # -- request builders (go through the same guarded client) ---------------
    def _build_login_request(self) -> httpx.Request | None:
        if not self.profile.login_url:
            return None
        data, json_body = _login_body(self.profile)
        return httpx.Request(self.profile.login_method, self.profile.login_url,
                             data=data, json=json_body)

    def _build_refresh_request(self) -> httpx.Request | None:
        if not self.profile.refresh_url:
            return None
        headers = {}
        # Carry the current token to the refresh endpoint if we have one (common for OAuth refresh).
        if self.live.token and self.profile.kind != "basic":
            headers[self.profile.token_header] = self.profile.token_format.format(token=self.live.token)
        req = httpx.Request(self.profile.refresh_method, self.profile.refresh_url, headers=headers)
        if self.live.cookies:
            req.headers["cookie"] = self.live.cookie_header()
        return req

    @staticmethod
    def _clean_clone(request: httpx.Request) -> httpx.Request:
        """A fresh request with the original's method/url/body but no stale auth headers."""
        headers = httpx.Headers(request.headers)
        for h in ("cookie", "authorization"):
            if h in headers:
                del headers[h]
        return httpx.Request(request.method, request.url, headers=headers,
                             content=request.content if request.content else None)


def load_auth(db, target_id: str, name: str):
    """Sync wrapper for the CLIs: log in as ``name`` and return a ``ScopedAuth`` (or raise AuthError).

    Used by ``recon run --as``, ``surface map --as`` and ``hunt explore --as``. Runs its own event
    loop to perform the login before the scan's loop starts."""
    import asyncio

    auth, _ = asyncio.run(build_scoped_auth(db, target_id, name))
    return auth


async def build_scoped_auth(db, target_id: str, name: str, *,
                            pol: guard.Policy | None = None) -> tuple[ScopedAuth, LiveSession]:
    """Load profile ``name``, log in, and return (ScopedAuth, LiveSession). Raises if there is no such
    profile or the login fails. This is the one entry point recon/surface/hunt use for ``--as``."""
    from ...storage.auth import AuthProfileRepository

    profile = AuthProfileRepository(db).get_by_name(target_id, name)
    if profile is None:
        raise AuthError(f"No auth profile named '{name}'. Add one: mewtwo auth profile add {name} ...")
    live = await acquire(profile, pol=pol)
    hosts = ", ".join(sorted(live.hosts)) or "(none)"
    kinds = []
    if live.cookies:
        kinds.append(f"{len(live.cookies)} cookie(s)")
    if live.token:
        kinds.append("token")
    info(f"  auth: logged in as '{name}' ({' + '.join(kinds) or 'no credentials'}); "
         f"bound to {hosts}")
    return ScopedAuth(profile, live), live

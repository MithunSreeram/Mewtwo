"""Authenticated-session profiles (v1.5) — how Mewtwo logs in and stays logged in.

An ``AuthProfile`` is the *recipe* for one test identity: how to obtain live credentials (a login
POST, a static bearer token, or HTTP basic), how to recognise that the session has expired, and how
to refresh it. The live credentials themselves (the cookies and the token acquired at run time) are
held in a ``LiveSession`` for the length of a run and are never written to the request log.

Two rules this layer never breaks, enforced in ``mewtwo.modules.auth.session``:
  * credentials are *host-bound*: they are attached only to requests whose host is one the session
    was obtained for, so a token for ``app.example.com`` never rides along to another host, and
  * every request — the login, the refresh and the authenticated traffic — still goes through the
    scope guard, so nothing a profile does can reach a host the workspace scope does not allow.
"""

from __future__ import annotations

import uuid
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field

AuthKind = Literal["form", "token", "basic"]


class AuthProfile(BaseModel):
    """The login recipe for one identity. Stored per target in the workspace DB."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    target_id: str
    name: str
    kind: AuthKind = "form"

    # --- form login ---------------------------------------------------------
    login_url: str = ""
    login_method: str = "POST"
    body_type: Literal["form", "json"] = "form"
    username: str = ""
    username_field: str = "username"
    password_field: str = "password"
    # Password: kept in the workspace DB for a test account, or read from an env var by name.
    password: str = ""
    password_env: str = ""
    extra_fields: dict[str, str] = Field(default_factory=dict)

    # --- token captured from the login response (optional, alongside cookies) ---
    token_json_path: str = ""          # e.g. "data.access_token"; empty = cookie-only session
    capture_cookies: bool = True

    # --- static token (kind="token") ---------------------------------------
    token: str = ""
    token_env: str = ""

    # --- how a captured/static token is sent --------------------------------
    token_header: str = "Authorization"
    token_format: str = "Bearer {token}"

    # --- refresh ------------------------------------------------------------
    refresh_url: str = ""
    refresh_method: str = "POST"
    refresh_json_path: str = ""        # where the new access token sits in the refresh response
    reauth_statuses: list[int] = Field(default_factory=lambda: [401])

    # --- scope binding ------------------------------------------------------
    # Hosts the credentials may be attached to. The login/refresh host is always included; add more
    # (same program, different subdomain) only when the token is valid there.
    hosts: list[str] = Field(default_factory=list)

    notes: str = ""

    def bound_hosts(self) -> set[str]:
        """Every host these credentials may be sent to (login/refresh host + configured extras)."""
        out = {h.lower() for h in self.hosts if h}
        for u in (self.login_url, self.refresh_url):
            host = (urlparse(u).hostname or "").lower() if u else ""
            if host:
                out.add(host)
        return out

    def resolved_password(self) -> str:
        """The password to send: the env var if ``password_env`` is set, else the stored value."""
        import os

        if self.password_env:
            return os.environ.get(self.password_env, "")
        return self.password

    def resolved_token(self) -> str:
        import os

        if self.token_env:
            return os.environ.get(self.token_env, "")
        return self.token


class LiveSession(BaseModel):
    """Credentials in hand during a run: the Cookie value and/or a token, with the hosts they bind to."""

    profile_name: str
    cookies: dict[str, str] = Field(default_factory=dict)
    token: str = ""
    hosts: set[str] = Field(default_factory=set)

    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def is_empty(self) -> bool:
        return not self.cookies and not self.token

"""mewtwo auth — authenticated-session profiles, so scans can run behind a login.

A profile is the recipe for one test identity. Scans use it with ``--as <name>``:
    mewtwo recon run --as alice       # crawl while logged in
    mewtwo surface map --as alice     # map the authenticated surface too
    mewtwo hunt explore --as alice    # test vectors behind the login

Use only accounts you own on a target in scope. Credentials live only in this workspace's DB
(or an env var you name), and are never written to the request log.
"""

from __future__ import annotations

import asyncio
import json

import click
from rich.table import Table

from ... import config
from ...db import get_db
from ...models.auth import AuthProfile
from ...storage.auth import AuthProfileRepository
from ...utils.console import console, error, info, success, warn


def _db_and_target():
    db = get_db(config.db_path())
    targets = list(db["targets"].rows)
    if not targets:
        raise click.ClickException("No target in workspace. Run: mewtwo init <name>")
    return db, targets[0]["id"]


@click.group("auth")
def auth_group():
    """Log in and scan behind auth. Use test accounts you own on an in-scope target."""


@auth_group.group("profile")
def profile_group():
    """Manage login recipes (one per test identity)."""


@profile_group.command("add")
@click.argument("name")
@click.option("--kind", type=click.Choice(["form", "token", "basic"]), default="form",
              show_default=True)
@click.option("--login-url", default="", help="form: URL to send the login request to (in scope).")
@click.option("--method", "login_method", default="POST", show_default=True)
@click.option("--body", "body_type", type=click.Choice(["form", "json"]), default="form",
              show_default=True, help="form: how to encode the login body.")
@click.option("--username", default="")
@click.option("--username-field", default="username", show_default=True)
@click.option("--password", default="", help="Test-account password (stored in this workspace's DB).")
@click.option("--password-env", default="", help="Read the password from this env var instead.")
@click.option("--field", "extra_fields", multiple=True,
              help="Extra login body field 'name=value' (e.g. a CSRF token). Repeatable.")
@click.option("--token-json-path", default="",
              help="form: dotted path to a token in the login JSON response, e.g. data.access_token.")
@click.option("--token", default="", help="kind=token: the bearer/static token value.")
@click.option("--token-env", default="", help="kind=token: read the token from this env var.")
@click.option("--token-header", default="Authorization", show_default=True)
@click.option("--token-format", default="Bearer {token}", show_default=True,
              help="How the token is sent; {token} is substituted.")
@click.option("--refresh-url", default="", help="Optional endpoint to refresh the session on expiry.")
@click.option("--refresh-method", default="POST", show_default=True)
@click.option("--refresh-json-path", default="",
              help="Dotted path to the new token in the refresh response.")
@click.option("--reauth-status", "reauth_statuses", multiple=True, type=int,
              help="HTTP status that means 'expired, refresh now' (default 401). Repeatable.")
@click.option("--host", "hosts", multiple=True,
              help="Extra host the credentials may be sent to (login/refresh host is always included).")
@click.option("--notes", default="")
def profile_add(name, kind, login_url, login_method, body_type, username, username_field,
                password, password_env, extra_fields, token_json_path, token, token_env,
                token_header, token_format, refresh_url, refresh_method, refresh_json_path,
                reauth_statuses, hosts, notes):
    """Add or replace a login profile. Use test accounts you own, on an in-scope target."""
    db, tid = _db_and_target()
    extra = {}
    for f in extra_fields:
        if "=" not in f:
            raise click.BadParameter(f"--field must look like name=value, got {f!r}")
        k, v = f.split("=", 1)
        extra[k.strip()] = v.strip()

    profile = AuthProfile(
        target_id=tid, name=name, kind=kind,
        login_url=login_url, login_method=login_method.upper(), body_type=body_type,
        username=username, username_field=username_field,
        password=password, password_env=password_env, extra_fields=extra,
        token_json_path=token_json_path, token=token, token_env=token_env,
        token_header=token_header, token_format=token_format,
        refresh_url=refresh_url, refresh_method=refresh_method.upper(),
        refresh_json_path=refresh_json_path,
        reauth_statuses=list(reauth_statuses) or [401],
        hosts=list(hosts), notes=notes,
    )
    _validate(profile)
    repo = AuthProfileRepository(db)
    repo.remove(tid, name)
    repo.upsert(profile)
    bound = ", ".join(sorted(profile.bound_hosts())) or "(set --login-url or --host)"
    success(f"Auth profile '{name}' saved ({kind}). Credentials bind to: {bound}.")
    if kind == "form" and not (profile.password or profile.password_env):
        warn("No password set — add --password or --password-env before you log in.")


def _validate(p: AuthProfile) -> None:
    if p.kind == "form" and not p.login_url:
        raise click.BadParameter("form login needs --login-url.")
    if p.kind == "token" and not (p.token or p.token_env):
        raise click.BadParameter("kind=token needs --token or --token-env.")
    if p.kind == "basic" and not p.username:
        raise click.BadParameter("kind=basic needs --username.")
    if not p.bound_hosts():
        raise click.BadParameter("No host to bind credentials to — set --login-url or --host.")


@profile_group.command("list")
def profile_list():
    """List login profiles for the active target."""
    db, tid = _db_and_target()
    profiles = AuthProfileRepository(db).for_target(tid)
    if not profiles:
        info("No auth profiles yet. Add one: mewtwo auth profile add <name> --login-url ...")
        return
    t = Table("Name", "Kind", "Login / token", "Refresh", "Bound hosts")
    for p in profiles:
        where = p.login_url or ("env:" + p.token_env if p.token_env else "(static token)")
        refresh = p.refresh_url or ("re-login" if p.kind == "form" else "—")
        t.add_row(p.name, p.kind, where[:40], refresh[:30], ", ".join(sorted(p.bound_hosts())))
    console.print(t)


@profile_group.command("show")
@click.argument("name")
def profile_show(name):
    """Show one profile (secrets are redacted)."""
    db, tid = _db_and_target()
    p = AuthProfileRepository(db).get_by_name(tid, name)
    if not p:
        error(f"No auth profile named '{name}'.")
        raise SystemExit(1)
    d = json.loads(p.model_dump_json())
    for secret in ("password", "token"):
        if d.get(secret):
            d[secret] = "***redacted***"
    console.print_json(data=d)


@profile_group.command("remove")
@click.argument("name")
def profile_remove(name):
    db, tid = _db_and_target()
    AuthProfileRepository(db).remove(tid, name)
    success(f"Auth profile '{name}' removed.")


@auth_group.command("login")
@click.argument("name")
@click.option("--save-authz", is_flag=True,
              help="Also save the live session as an authz identity, so 'mewtwo authz' can replay it.")
def login_cmd(name, save_authz):
    """Log in with a profile and show what was captured (a quick check before a scan).

    Honours --dry-run: nothing is sent and no session is obtained."""
    from .session import AuthError, acquire

    db, tid = _db_and_target()
    profile = AuthProfileRepository(db).get_by_name(tid, name)
    if not profile:
        error(f"No auth profile named '{name}'.")
        raise SystemExit(1)
    try:
        live = asyncio.run(acquire(profile))
    except AuthError as e:
        error(str(e))
        raise SystemExit(1)

    bound = ", ".join(sorted(live.hosts))
    success(f"Logged in as '{name}'. Bound to: {bound}")
    if live.cookies:
        console.print(f"  Cookies: {', '.join(live.cookies)}")
    if live.token:
        console.print(f"  Token:   captured ({len(live.token)} chars)")
    console.print("[dim]Use it: mewtwo recon run --as "
                  f"{name}  ·  mewtwo surface map --as {name}  ·  mewtwo hunt explore --as {name}[/dim]")

    if save_authz:
        _save_as_authz(db, tid, profile, live)


def _save_as_authz(db, tid, profile, live) -> None:
    """Register the live session's headers as an authz identity (for the IDOR replay matrix)."""
    import uuid

    headers = {}
    if live.cookies:
        headers["Cookie"] = live.cookie_header()
    if live.token:
        if profile.kind == "basic":
            headers[profile.token_header] = live.token
        else:
            headers[profile.token_header] = profile.token_format.format(token=live.token)
    if not headers:
        warn("Nothing to save: the session has no cookies or token.")
        return
    db["authz_sessions"].delete_where("target_id = ? AND name = ?", [tid, profile.name])
    db["authz_sessions"].insert({"id": str(uuid.uuid4()), "target_id": tid, "name": profile.name,
                                 "headers_json": json.dumps(headers),
                                 "notes": f"captured by auth login ({profile.kind})"}, pk="id")
    success(f"Saved live session as authz identity '{profile.name}': mewtwo authz run")

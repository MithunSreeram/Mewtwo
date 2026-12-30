"""The id-swap probe (v1.6) — active, cross-account broken-object-level-authorization (BOLA / IDOR).

The authorization *matrix* (``matrix.py``) is passive: it replays traffic you already captured as
other identities. This probe is active and symmetric. You tell it which objects two (or more) test
accounts each *own* — the URLs that return them, object id and all — and it logs in as each account
and has every account try to read every *other* account's objects:

    owner A's object  ─ fetched as A ─▶  baseline (A's own data)
                       ─ fetched as B ─▶  if B gets A's data, that is a BOLA leak
                       ─ fetched anon ─▶  if anyone-with-no-login gets it too, it is just public

A leak (another account receives the owner's object, byte-for-byte or value-for-value) is broken
object-level authorization: the server keyed the object by the id in the request, not by who is
asking. A 401/403/redirect/404 is a proper denial. An endpoint the anonymous replay can read is
public, so it is never reported for any account.

Three lines keep this safe, and the toolkit enforces them, not any caller:
  * **Read-only / non-destructive.** Only safe methods (GET/HEAD/OPTIONS) are ever sent; an object
    reference with any other method is dropped before a request is built. The probe compares another
    account's response to the owner's — it never modifies or deletes another account's data.
  * **Scope guard.** Every request — each login, each object fetch — goes through ``guard.client``,
    so scope, rate limit, required headers, ``--dry-run`` and the request log apply exactly as
    everywhere else. The object URL comes from a stored :class:`ObjectRef`, and the guard sees it.
  * **Host-bound credentials.** Each account's session is a :class:`ScopedAuth` (or a static
    identity) that attaches its credentials only to its own bound hosts, so one account's token is
    never sent to another host, even one in scope.

It ties into the plan: an *authorization* objective on the ready frontier is worked by this probe
rather than the AI-payload explorer, and its outcome (a finding, or a clean no-finding) feeds the
objective graph like any other (see ``modules/hunt/explore.py``).
"""

from __future__ import annotations

import json
import uuid
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from ... import guard
from ...models.authz import SAFE_METHODS, ObjectRef
from ...models.finding import Evidence, Finding, FindingStatus, Severity
from ...storage.authz import ObjectRepository
from ...storage.findings import FindingRepository
from ...utils.console import info, warn
from .matrix import compare  # same verdict rules as the passive matrix

ANON = "anonymous"
_REFERENCES = [
    "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    "https://owasp.org/www-project-api-security/",
    "https://cwe.mitre.org/data/definitions/639.html",
]


class _StaticAuth(httpx.Auth):
    """Attach a fixed identity's headers (from the authz matrix's ``authz_sessions``) to its bound
    hosts only — the static-identity counterpart to ``ScopedAuth`` for accounts that have no live
    login profile. Host-bound exactly like ``ScopedAuth``: nothing is added off the bound hosts."""

    def __init__(self, headers: dict[str, str], hosts: set[str]):
        self._headers = dict(headers)
        self._hosts = {h.lower() for h in hosts if h}

    def auth_flow(self, request):
        if (request.url.host or "").lower() in self._hosts:
            for k, v in self._headers.items():
                request.headers[k] = v
        yield request


async def _auth_for(db, target_id: str, name: str, bound_hosts: set[str],
                    pol: guard.Policy | None):
    """Resolve ``name`` to an ``httpx.Auth``: a live login profile first (PR #11 auth sessions),
    then a static authz identity. Returns None (with a warning) if neither exists or login fails."""
    from ...storage.auth import AuthProfileRepository

    if AuthProfileRepository(db).get_by_name(target_id, name) is not None:
        from ..auth.session import AuthError, build_scoped_auth
        try:
            auth, _ = await build_scoped_auth(db, target_id, name, pol=pol)
            return auth
        except AuthError as e:
            warn(f"  id-swap: could not log in as '{name}': {e}")
            return None

    rows = list(db["authz_sessions"].rows_where("target_id = ? AND name = ?", [target_id, name]))
    if rows:
        headers = json.loads(rows[0]["headers_json"] or "{}")
        info(f"  id-swap: using static authz identity '{name}' ({', '.join(headers) or 'no headers'})")
        return _StaticAuth(headers, bound_hosts)

    warn(f"  id-swap: no auth profile or authz identity named '{name}'; skipping it")
    return None


async def _fetch(http: httpx.AsyncClient, obj: ObjectRef) -> tuple[int, str]:
    """One scope-checked, read-only request for ``obj``. (-1, '') if the guard blocked it or it errored."""
    try:
        resp = await http.request(obj.method.upper(), obj.url)
    except guard.OutOfScopeError:
        return -1, ""
    except Exception as e:  # noqa: BLE001 — a network error must not crash the run
        warn(f"    request failed ({obj.method} {obj.url}): {type(e).__name__}")
        return -1, ""
    return resp.status_code, resp.text


def _redacted_request(obj: ObjectRef, account: str) -> str:
    """Evidence for a replayed request — the method and URL, never the credentials. The live session's
    cookies/token are deliberately not written here (the request log never carries them either)."""
    return f"{obj.method.upper()} {obj.url}\n(sent as session '{account}'; auth headers redacted)"


async def _evaluate_object(obj: ObjectRef, owner_client: httpx.AsyncClient,
                           others: dict[str, httpx.AsyncClient],
                           anon_client: httpx.AsyncClient | None) -> dict:
    """Fetch ``obj`` as its owner (baseline), anonymously (public check) and as every other account.

    Returns a dict: ``owner_status``/``owner_body``, ``public`` (anon sees the same data), and
    ``results`` mapping each other account to (verdict, detail, status, body)."""
    owner_status, owner_body = await _fetch(owner_client, obj)
    out: dict = {"owner_status": owner_status, "owner_body": owner_body, "public": False, "results": {}}
    if owner_status != 200 or len(owner_body) < 2:
        return out  # no usable baseline — the owner cannot read its own object, so nothing to compare

    if anon_client is not None:
        a_status, a_body = await _fetch(anon_client, obj)
        verdict, _ = compare(owner_status, owner_body, a_status, a_body)
        out["public"] = verdict == "same"

    for name, client in others.items():
        status, body = await _fetch(client, obj)
        if status < 0:
            out["results"][name] = ("error", "request blocked or failed", status, "")
            continue
        verdict, detail = compare(owner_status, owner_body, status, body)
        out["results"][name] = (verdict, detail, status, body)
    return out


def _make_finding(obj: ObjectRef, attacker: str, detail: str, owner_body: str,
                  attacker_status: int, attacker_body: str) -> Finding:
    tpl = obj.template()
    return Finding(
        target_id=obj.target_id,
        title=f"Broken object-level authorization: {attacker} can read {obj.owner}'s object at {tpl}",
        vuln_class="IDOR",
        severity=Severity.HIGH,
        status=FindingStatus.DRAFT,
        url=obj.url,
        description=(
            f"`{obj.owner}` owns the object at `{obj.url}`. Requesting that same URL as **{attacker}** "
            f"(a different account) returned the owner's object ({detail}), so the server authorises by "
            f"the id in the request, not by who is asking. Confirm by hand that {attacker} should not "
            f"see {obj.owner}'s data."
        ),
        reproduction_steps=[
            f"Log in as {obj.owner} and GET {obj.url} — this is {obj.owner}'s own object (baseline saved).",
            f"Log in as {attacker} (a separate account) and GET the same URL, swapping no id.",
            f"Compare: {attacker} receives {obj.owner}'s object ({detail}). Only safe GET requests were sent.",
        ],
        evidence=[
            Evidence(kind="response", content=owner_body[:3000],
                     caption=f"Owner's response as {obj.owner} (baseline)"),
            Evidence(kind="request", content=_redacted_request(obj, attacker),
                     caption=f"Replayed request as {attacker}"),
            Evidence(kind="response", content=f"HTTP {attacker_status}\n\n{attacker_body[:3000]}",
                     caption=f"Response as {attacker} (same as owner's)"),
        ],
        references=_REFERENCES,
        tags=["authz-idswap", f"as:{attacker}", f"owner:{obj.owner}"],
    )


async def _cross_check(db, target_id: str, objects: list[ObjectRef], auths: dict[str, httpx.Auth],
                       *, findings_repo: FindingRepository, pol: guard.Policy | None,
                       store_results: bool = True) -> dict:
    """Core engine: for each object, fetch as owner + anonymous + every other account, compare, and
    record leaks as draft findings. ``auths`` maps account name -> httpx.Auth (the owner of each
    object must be a key). Returns counts and the findings created."""
    counts = {"objects": 0, "checks": 0, "leaks": 0, "denied": 0, "different": 0,
              "public": 0, "owner_error": 0, "error": 0, "findings": 0}
    findings: list[Finding] = []
    reported: set[tuple[str, str, str]] = set()   # (template, attacker, owner) — one finding per run
    run_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    async with AsyncExitStack() as stack:
        # One client per account (so each carries its own host-bound session) plus one anonymous.
        clients: dict[str, httpx.AsyncClient] = {}
        for name, auth in auths.items():
            clients[name] = await stack.enter_async_context(
                guard.client(follow_redirects=False, pol=pol, auth=auth))
        anon_client = await stack.enter_async_context(
            guard.client(follow_redirects=False, pol=pol))

        for obj in objects:
            if not obj.is_safe():
                warn(f"  id-swap: dropping {obj.method} {obj.url} — only safe methods are probed")
                continue
            owner_client = clients.get(obj.owner)
            if owner_client is None:
                warn(f"  id-swap: no session for owner '{obj.owner}'; skipping {obj.url}")
                continue
            others = {n: c for n, c in clients.items() if n != obj.owner}
            if not others:
                continue
            counts["objects"] += 1

            ev = await _evaluate_object(obj, owner_client, others, anon_client)
            if ev["owner_status"] != 200 or len(ev["owner_body"]) < 2:
                counts["owner_error"] += 1
                warn(f"  id-swap: owner '{obj.owner}' got HTTP {ev['owner_status']} for its own "
                     f"{obj.url}; cannot compare, skipping")
                continue
            if ev["public"]:
                counts["public"] += 1

            for attacker, (verdict, detail, status, body) in ev["results"].items():
                counts["checks"] += 1
                stored_verdict = verdict
                if verdict == "same":
                    stored_verdict = "public" if ev["public"] else "leak"
                if stored_verdict == "leak":
                    counts["leaks"] += 1
                elif verdict in ("denied", "different", "error"):
                    counts[verdict] += 1

                if store_results:
                    db["authz_crossref"].insert({
                        "id": str(uuid.uuid4()), "target_id": target_id, "object_id": obj.id,
                        "template": obj.template(), "owner": obj.owner, "as_account": attacker,
                        "url": obj.url, "status": status, "resp_len": len(body),
                        "verdict": stored_verdict, "detail": detail, "run_at": run_at,
                    }, pk="id")

                if stored_verdict != "leak":
                    continue
                key = (obj.template(), attacker, obj.owner)
                if key in reported:
                    continue
                reported.add(key)
                f = _make_finding(obj, attacker, detail, ev["owner_body"], status, body)
                findings_repo.upsert(f)
                findings.append(f)
                counts["findings"] += 1

    return counts, findings


async def run_idswap(db, target_id: str, accounts: list[str] | None = None, *,
                     only_templates: list[str] | None = None, limit: int = 200,
                     pol: guard.Policy | None = None) -> tuple[dict, list[Finding]]:
    """Flat run: cross-check every registered object across ``accounts`` (default: all owners).

    Honours ``--dry-run`` (nothing is sent; logins are refused by the guard, so the probe just
    reports that it would run). Returns (counts, findings)."""
    p = pol or guard.policy()
    repo = ObjectRepository(db)
    objects = repo.for_target(target_id)
    if only_templates:
        wanted = set(only_templates)
        objects = [o for o in objects if o.template() in wanted]
    objects = objects[:limit]

    empty = {"objects": 0, "checks": 0, "leaks": 0, "denied": 0, "different": 0,
             "public": 0, "owner_error": 0, "error": 0, "findings": 0}
    if not objects:
        info("No objects registered. Add some: mewtwo authz object add --owner <acct> --url <url>")
        return empty, []

    owners = sorted({o.owner for o in objects})
    names = [a for a in (accounts or owners) if a != ANON]
    present = [n for n in names if any(o.owner == n for o in objects)]
    if len({o.owner for o in objects if o.owner in (names or owners)}) < 2:
        info("The id-swap probe needs objects owned by at least two accounts "
             f"(found owners: {', '.join(owners) or 'none'}).")
        return empty, []

    if p.dry_run:
        info(f"[dry-run] would log in as {', '.join(present)} and cross-check "
             f"{len(objects)} object(s); nothing is sent.")
        return empty, []

    # Resolve each account to an auth, binding static identities to the hosts of their own objects.
    hosts_by_owner: dict[str, set[str]] = {}
    for o in objects:
        hosts_by_owner.setdefault(o.owner, set()).add(o.host())
    auths: dict[str, httpx.Auth] = {}
    for name in present:
        auth = await _auth_for(db, target_id, name, hosts_by_owner.get(name, set()), p)
        if auth is not None:
            auths[name] = auth
    if len(auths) < 2:
        warn("Fewer than two accounts could be authenticated; nothing to swap.")
        return empty, []

    # Only probe objects whose owner was authenticated.
    objects = [o for o in objects if o.owner in auths]
    findings_repo = FindingRepository(db)
    counts, findings = await _cross_check(db, target_id, objects, auths,
                                          findings_repo=findings_repo, pol=p)
    return counts, findings


async def probe_vector(db, target_id: str, vector, auths: dict[str, httpx.Auth], *,
                       findings_repo: FindingRepository, pol: guard.Policy | None = None,
                       limit: int = 50) -> tuple[list[Finding], str, dict]:
    """Plan-path entry: cross-check the registered objects that belong to ``vector``'s endpoint.

    ``vector`` is the AttackVector an authorization objective names; its path selects which objects
    to swap. ``auths`` are the already-logged-in accounts (the explorer acquires them once). Returns
    (findings, outcome, counts) where outcome is 'finding' / 'no-finding' / 'blocked' for the plan."""
    p = pol or guard.policy()
    v_path = urlsplit(vector.url).path or "/"
    v_host = (urlsplit(vector.url).hostname or "").lower()
    objects = [o for o in ObjectRepository(db).for_target(target_id)
               if o.template() == v_path and (not v_host or o.host() == v_host) and o.is_safe()]
    objects = objects[:limit]
    if not objects:
        return [], "blocked", {"objects": 0, "note": "no registered objects for this endpoint"}
    if len({o.owner for o in objects if o.owner in auths}) < 2:
        return [], "blocked", {"objects": len(objects), "note": "need two authenticated owners"}

    objects = [o for o in objects if o.owner in auths]
    counts, findings = await _cross_check(db, target_id, objects, auths,
                                          findings_repo=findings_repo, pol=p)
    outcome = "finding" if counts["findings"] else "no-finding"
    return findings, outcome, counts


async def cross_check_objects(db, target_id: str, auths: dict[str, httpx.Auth], *,
                              findings_repo: FindingRepository, pol: guard.Policy | None = None,
                              only_templates: list[str] | None = None,
                              limit: int = 200) -> tuple[dict, list[Finding]]:
    """Cross-check every registered object owned by one of ``auths`` (optionally one endpoint path).

    The flat counterpart to :func:`probe_vector`, used by the non-plan explorer and reusable wherever
    the accounts are already logged in. Needs objects owned by at least two of the given accounts."""
    p = pol or guard.policy()
    objects = ObjectRepository(db).for_target(target_id)
    if only_templates:
        wanted = set(only_templates)
        objects = [o for o in objects if o.template() in wanted]
    objects = [o for o in objects if o.owner in auths and o.is_safe()][:limit]
    empty = {"objects": 0, "checks": 0, "leaks": 0, "denied": 0, "different": 0,
             "public": 0, "owner_error": 0, "error": 0, "findings": 0}
    if len({o.owner for o in objects}) < 2:
        return empty, []
    return await _cross_check(db, target_id, objects, auths, findings_repo=findings_repo, pol=p)


async def acquire_accounts(db, target_id: str, names: list[str], *,
                           pol: guard.Policy | None = None) -> dict[str, httpx.Auth]:
    """Log in (or load the static identity for) each named account once, for the plan-driven explorer.

    Binds a static identity to the hosts of the objects it owns. Accounts that can't be resolved are
    left out (with a warning); the caller decides whether two remain."""
    p = pol or guard.policy()
    hosts_by_owner: dict[str, set[str]] = {}
    for o in ObjectRepository(db).for_target(target_id):
        hosts_by_owner.setdefault(o.owner, set()).add(o.host())
    auths: dict[str, httpx.Auth] = {}
    for name in names:
        if name == ANON:
            continue
        auth = await _auth_for(db, target_id, name, hosts_by_owner.get(name, set()), p)
        if auth is not None:
            auths[name] = auth
    return auths

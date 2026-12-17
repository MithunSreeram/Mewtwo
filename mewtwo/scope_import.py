"""Import a program's published scope from HackerOne or Bugcrowd.

Two ways in, both ending in the same review list:

* the platform's own API, with the user's API credentials (used for that one request and never
  stored or logged), through `guard.platform_client()`, which can only reach the platforms'
  API hosts;
* text the user pastes or uploads: HackerOne's scope CSV, HackerOne or Bugcrowd API JSON.

Nothing is saved here. `parse_*` turn platform data into `ImportItem`s, `classify()` decides what
each
one would become in Mewtwo (an in-scope rule, an out-of-scope rule, or a listed asset that is not a
network rule), and the dashboard shows that list for the user to confirm before anything is added.

Field names follow the platforms' documentation:

* HackerOne Hacker API, ``GET /v1/hackers/programs/{handle}/structured_scopes``: JSON:API objects of
  type ``structured-scope`` whose attributes include ``asset_type``, ``asset_identifier``,
  ``eligible_for_bounty``, ``eligible_for_submission``, ``instruction`` and ``max_severity``.
  The scope CSV a program page offers has ``identifier`` in place of ``asset_identifier``.
  ``eligible_for_submission: false`` is how HackerOne lists an out-of-scope asset.
* Bugcrowd: targets have ``name``, ``category``, ``description``, ``uri``, ``ip_address`` and tags,
  and
  belong to target groups with ``name``, ``description`` and ``in_scope``. The Hacker API serves an
  engagement's scope at ``GET /v1/engagements/{id}/scope``. Its exact response layout isn't in the
  public docs, so the Bugcrowd parser accepts the shapes these fields come in (JSON:API ``data`` and
  ``included``, nested groups with targets, or in/out lists) instead of one fixed layout.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import asdict, dataclass, field

from . import guard

# HackerOne asset types that describe something reachable over the network.
H1_WEB = {"URL", "WILDCARD", "CIDR", "IP_ADDRESS", "DOMAIN", "API"}
# Bugcrowd target categories that describe something reachable over the network.
BC_WEB = {
    "website",
    "web",
    "url",
    "api",
    "network",
    "ip",
    "ip_address",
    "cidr",
    "domain",
    "wildcard",
}
# Types that are never network rules, whatever the identifier looks like.
NOT_NETWORK = {
    "APPLE_STORE_APP_ID",
    "GOOGLE_PLAY_APP_ID",
    "OTHER_APK",
    "OTHER_IPA",
    "TESTFLIGHT",
    "WINDOWS_APP_STORE_APP_ID",
    "SOURCE_CODE",
    "DOWNLOADABLE_EXECUTABLES",
    "HARDWARE",
    "SMART_CONTRACT",
    "AI_MODEL",
    "TESTNET",
    "android",
    "ios",
    "mobile",
    "hardware",
    "iot",
    "executable",
    "source_code",
    "desktop",
}

_PLACEHOLDER = re.compile(r"\{[^}]*\}")
# "your-store.myshopify.com", "<your-tenant>.example.com", "[subdomain].example.com": a stand-in
# for the tester's own account, not a host the program owns.
_STAND_IN = re.compile(r"(^|[./])(your[-_]?[a-z0-9-]*|<[^>]*>|\[[^\]]*\]|xxx+)(\.|$)", re.I)
_COMMENT = re.compile(r"\s*\([^()]*\)\s*$")   # "*.example.com (all subdomains)"
_IP_RANGE = re.compile(r"^([0-9a-f.:]+)\s*-\s*([0-9a-f.:]+)$", re.I)
_MAX_RANGE_NETS = 64


@dataclass
class ImportItem:
    identifier: str
    asset_type: str = ""
    in_scope: bool = True
    bounty: bool | None = None
    instruction: str = ""
    max_severity: str = ""
    group: str = ""
    # filled in by classify()
    action: str = "skip"  # in | out | skip
    pattern: str = ""
    note: str = ""
    existing: str = ""  # in | out | info when the pattern is already a rule

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ImportResult:
    platform: str
    program: dict = field(default_factory=dict)  # name, handle, policy, offers_bounties, url
    items: list[ImportItem] = field(default_factory=list)
    suggestions: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        counts = {"in": 0, "out": 0, "skip": 0}
        for it in self.items:
            counts[it.action] = counts.get(it.action, 0) + 1
        return {
            "platform": self.platform,
            "program": self.program,
            "suggestions": self.suggestions,
            "items": [i.to_dict() for i in self.items],
            "counts": counts,
        }


def _truthy(v) -> bool | None:
    if isinstance(v, bool):
        return v
    if v is None or v == "":
        return None
    return str(v).strip().lower() in ("true", "1", "yes", "y", "t")


# --------------------------------------------------------------------------- HackerOne


def _h1_item(a: dict) -> ImportItem:
    ident = a.get("asset_identifier") if "asset_identifier" in a else a.get("identifier")
    submission = _truthy(a.get("eligible_for_submission"))
    return ImportItem(
        identifier=str(ident or "").strip(),
        asset_type=str(a.get("asset_type") or "").strip().upper(),
        in_scope=submission is not False,
        bounty=_truthy(a.get("eligible_for_bounty")),
        instruction=str(a.get("instruction") or "").strip(),
        max_severity=str(a.get("max_severity") or "").strip(),
    )


def parse_hackerone_csv(text: str) -> list[ImportItem]:
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    fields = {f.strip().lower() for f in (reader.fieldnames or [])}
    if not ({"identifier", "asset_identifier"} & fields) or "asset_type" not in fields:
        raise ValueError(
            "This CSV doesn't look like a HackerOne scope export "
            "(it needs identifier and asset_type columns)."
        )
    return [_h1_item({(k or "").strip().lower(): v for k, v in row.items()}) for row in reader]


def parse_hackerone_json(data) -> list[ImportItem]:
    """Structured scopes from the Hacker API: a page (``data`` list), a program object with a
    ``structured_scopes`` relationship, a bare list, or
    ``{"targets": {"in_scope", "out_of_scope"}}``."""
    if isinstance(data, dict) and isinstance(data.get("targets"), dict):
        t = data["targets"]
        out = []
        for key, in_scope in (("in_scope", True), ("out_of_scope", False)):
            for a in t.get(key) or []:
                it = _h1_item(a)
                it.in_scope = in_scope and it.in_scope
                out.append(it)
        return out
    objs = None
    if isinstance(data, list):
        objs = data
    elif isinstance(data, dict):
        if isinstance(data.get("data"), list):
            objs = data["data"]
        else:
            node = data.get("data") if isinstance(data.get("data"), dict) else data
            rel = (node.get("relationships") or {}).get("structured_scopes") or {}
            if isinstance(rel.get("data"), list):
                objs = rel["data"]
    if objs is None:
        raise ValueError("No HackerOne structured scopes found in that JSON.")
    items = []
    for o in objs:
        if not isinstance(o, dict):
            continue
        a = o.get("attributes") if isinstance(o.get("attributes"), dict) else o
        if a.get("asset_identifier") is None and a.get("identifier") is None:
            continue
        items.append(_h1_item(a))
    return items


def hackerone_program(data) -> dict:
    """Name, handle, policy text and bounty flag from ``GET /v1/hackers/programs/{handle}``."""
    node = (
        data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), dict) else data
    )
    a = (node or {}).get("attributes") or {}
    handle = a.get("handle") or ""
    return {
        "name": a.get("name") or handle,
        "handle": handle,
        "policy": a.get("policy") or "",
        "offers_bounties": a.get("offers_bounties"),
        "state": a.get("state") or "",
        "url": f"https://hackerone.com/{handle}" if handle else "",
    }


# --------------------------------------------------------------------------- Bugcrowd


def _bc_target(t: dict, in_scope: bool, group: str, bounty=None) -> list[ImportItem]:
    a = t.get("attributes") if isinstance(t.get("attributes"), dict) else t
    cat = str(a.get("category") or a.get("type") or "").strip()
    name = str(a.get("name") or a.get("target") or "").strip()
    uri = str(a.get("uri") or "").strip()
    ip = a.get("ip_address") or a.get("ip_addresses") or a.get("ipAddress") or ""
    desc = str(a.get("description") or "").strip()
    ips = (
        [str(x).strip() for x in ip if x]
        if isinstance(ip, list)
        else [x.strip() for x in str(ip).split(",") if x.strip()]
    )
    idents = []
    if uri:
        idents.append(uri)
    elif name and not ips:  # a network target named "Office network" is its IP list
        idents.append(name)
    idents += ips
    if not idents:
        return []
    return [
        ImportItem(
            identifier=i,
            asset_type=cat,
            in_scope=in_scope,
            bounty=bounty,
            instruction=desc if i == idents[0] else "",
            group=group or name,
        )
        for i in idents
    ]


def _group_in_scope(g: dict) -> bool:
    a = g.get("attributes") if isinstance(g.get("attributes"), dict) else g
    for key in ("in_scope", "inScope"):
        if key in a:
            return bool(_truthy(a[key]))
    name = re.sub(r"[-_\s]+", " ", str(a.get("name") or "").lower())
    return not ("out of scope" in name or "not in scope" in name)


def parse_bugcrowd_json(data) -> list[ImportItem]:
    items: list[ImportItem] = []
    if isinstance(data, dict) and isinstance(data.get("targets"), dict):  # in/out lists
        for key, flag in (("in_scope", True), ("out_of_scope", False)):
            for t in data["targets"].get(key) or []:
                items += _bc_target(t, flag, "")
        return items

    if isinstance(data, dict) and isinstance(data.get("data"), (list, dict)):  # JSON:API
        objs = data["data"] if isinstance(data["data"], list) else [data["data"]]
        objs = objs + [o for o in data.get("included") or [] if isinstance(o, dict)]
        groups = {o.get("id"): o for o in objs if "group" in str(o.get("type", "")).lower()}
        targets = [o for o in objs if str(o.get("type", "")).lower() in ("target", "targets")]
        if groups or targets:
            for t in targets:
                rel = ((t.get("relationships") or {}).get("target_group") or {}).get("data") or {}
                g = groups.get(rel.get("id")) if isinstance(rel, dict) else None
                if g is None:  # the group may point at its targets instead
                    for gg in groups.values():
                        tdata = ((gg.get("relationships") or {}).get("targets") or {}).get(
                            "data"
                        ) or []
                        if any(isinstance(x, dict) and x.get("id") == t.get("id") for x in tdata):
                            g = gg
                            break
                ga = (g or {}).get("attributes") or {}
                items += _bc_target(t, _group_in_scope(g) if g else True, ga.get("name", ""))
            if items:
                return items

    # nested: any list of groups that carry their own targets
    def walk(node):
        if isinstance(node, dict):
            tl = node.get("targets")
            if isinstance(tl, list) and (
                "in_scope" in node or "inScope" in node or "name" in node or "attributes" in node
            ):
                a = node.get("attributes") if isinstance(node.get("attributes"), dict) else node
                for t in tl:
                    if isinstance(t, dict):
                        items.extend(_bc_target(t, _group_in_scope(node), str(a.get("name") or "")))
                return
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(data)
    if not items and isinstance(data, list) and all(isinstance(x, dict) for x in data):
        for t in data:  # a bare list of targets
            items += _bc_target(t, True, "")
    if not items:
        raise ValueError("No Bugcrowd targets found in that JSON.")
    return items


def bugcrowd_program(data) -> dict:
    node = (
        data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), dict) else data
    )
    a = (node or {}).get("attributes") or node or {}
    code = a.get("code") or a.get("slug") or (node or {}).get("id") or ""
    return {
        "name": a.get("name") or code,
        "handle": str(code),
        "policy": a.get("brief") or a.get("description") or a.get("program_brief") or "",
        "offers_bounties": None,
        "url": "",
    }


# --------------------------------------------------------------------------- classify


def _clean(ident: str) -> str:
    s = ident.strip().strip("`'\"")
    if s.startswith("<") and s.endswith(">"):
        s = s[1:-1]
    s = _COMMENT.sub("", s).strip()
    s = _PLACEHOLDER.sub("*", s)  # {placeholder}.example.com means any label
    return s


def _looks_listed(part: str) -> bool:
    """Could this piece of a comma or space separated list be a host, URL, IP or CIDR?"""
    p = part.split("://", 1)[-1]
    host = re.split(r"[/:?#]", p, maxsplit=1)[0].rstrip(".")
    return bool(host) and ("." in host or ":" in p) and not any(c.isspace() for c in p)


def _split_list(ident: str, asset_type: str) -> list[str]:
    """'a.example.com, *.b.example.com' or '1.2.3.4 5.6.7.8' in one row: one item each.
    Free text with a host in it ('Third party apps - *.example.com') stays one item."""
    text = _COMMENT.sub("", ident.strip())
    if asset_type in ("CIDR", "IP_ADDRESS"):
        return [p for p in re.split(r"[,\s]+", text) if p]
    parts = [p.strip() for p in re.split(r"\s*[,;]\s*|\s+", text) if p.strip()]
    if len(parts) > 1 and all(_looks_listed(p) for p in parts):
        return parts
    return [ident]


def _expand_range(text: str) -> list[str] | None:
    """'10.0.0.1-10.0.0.20' as the CIDR blocks covering exactly that range, or None."""
    m = _IP_RANGE.match(text.strip())
    if not m:
        return None
    import ipaddress
    try:
        a, b = ipaddress.ip_address(m.group(1)), ipaddress.ip_address(m.group(2))
        nets = list(ipaddress.summarize_address_range(min(a, b), max(a, b)))
    except (ValueError, TypeError):
        return None
    if len(nets) > _MAX_RANGE_NETS or sum(n.num_addresses for n in nets) > 2**24:
        return None   # wider than a /8: left for the user to read
    return [str(n) for n in nets]


def _web_type(it: ImportItem, platform: str) -> str:
    """'web', 'not_network' or 'other' (OTHER / unknown: listed, never added as in-scope)."""
    t = it.asset_type
    if t in NOT_NETWORK or t.lower() in NOT_NETWORK:
        return "not_network"
    if (platform == "hackerone" and t in H1_WEB) or (
        platform == "bugcrowd" and t.lower() in BC_WEB
    ):
        return "web"
    return "other"


def _path_prefix(pattern: str, in_scope: bool) -> str:
    """A URL listed with a path means that path and what's under it.

    ``https://api.example.com/v2/`` in scope becomes ``…/v2/*``. Out of scope, any path becomes a
    prefix (``example.com/forum`` -> ``example.com/forum*``), so ``/forum/thread/1`` is blocked too;
    a block that is a little broad is safe, one that is too narrow lets requests through. An
    in-scope path without a trailing slash stays exact, the narrower reading."""
    rest = pattern.split("://", 1)[-1]
    if "/" not in rest:
        return pattern
    path = rest.split("/", 1)[1]
    if not path or path.endswith("*"):
        return pattern
    if not in_scope:
        return pattern.rstrip("/") + "*"
    if path.endswith("/"):
        return pattern + "*"
    return pattern


def _partial_wildcard(candidate: str) -> str:
    """'*ubereats.com' -> 'ubereats.com': a wildcard glued to the domain's first label."""
    host = re.split(r"[/:?#]", candidate.split("://", 1)[-1], maxsplit=1)[0].lower()
    m = re.match(r"^\*+([a-z0-9][a-z0-9-]*\.[a-z0-9.-]+)$", host)
    return m.group(1) if m else ""


def classify(
    items: list[ImportItem], platform: str, existing: dict[str, str] | None = None
) -> list[ImportItem]:
    """Decide what each item becomes. Out-of-scope web patterns are always added as blocks (that
    only
    ever narrows what the guard sends); in-scope ones only for network asset types."""
    existing = existing or {}
    expanded: list[ImportItem] = []
    for it in items:  # "a.example.com, b.example.com" or "1.2.3.4 5.6.7.8" in one row
        if _web_type(it, platform) == "not_network":
            parts = [it.identifier]
        else:
            parts = _split_list(it.identifier, it.asset_type)
        for p in parts or [""]:
            nets = _expand_range(p)
            for q in nets or [p]:
                row = ImportItem(**{**asdict(it), "identifier": q})
                if nets:
                    row.note = f"From the range {p}."
                expanded.append(row)

    seen: dict[str, ImportItem] = {}
    for it in expanded:
        kind = _web_type(it, platform)
        raw = _clean(it.identifier)
        if not raw:
            it.note = "Empty identifier."
            continue
        if kind == "not_network":
            what = it.asset_type or "This asset"
            it.note = f"{what} isn't a host or URL, so it's listed for reference only."
            continue
        if not it.in_scope and raw.strip("*. ") == "":
            it.note = (
                "Means 'everything else'. The guard already blocks anything that isn't in scope."
            )
            continue
        candidate = raw
        if not it.in_scope and "://" in candidate:
            candidate = candidate.split("://", 1)[1]  # block every scheme, not only the one listed
        if _STAND_IN.search(candidate.split("://", 1)[-1].split("/", 1)[0]):
            it.note = (
                "Looks like a stand-in for your own account or test instance, not a real host. "
                "Add your own one by hand once you've set it up."
            )
            continue
        host = re.split(r"[/:?#]", candidate.split("://", 1)[-1], maxsplit=1)[0].rstrip(".")
        if host != "*" and "." not in host and ":" not in candidate.split("://", 1)[-1]:
            it.note = (
                f"Listed as {it.asset_type or 'other'} on the platform. "
                f"'{it.identifier}' isn't a host name, so read the instruction."
            )
            continue
        try:
            v = guard.validate_pattern(candidate, block=not it.in_scope)
        except ValueError as e:
            it.note = (
                (
                    f"Listed as {it.asset_type or 'other'} on the platform "
                    "and isn't a host pattern. "
                    "Read the instruction."
                )
                if kind == "other"
                else f"Not added: {e}"
            )
            if it.in_scope and _partial_wildcard(candidate):
                base = _partial_wildcard(candidate)
                it.note = (
                    f"Not added: '{it.identifier}' would also match other people's domains "
                    f"(e.g. evil{base}). If you may test {base} and its subdomains, "
                    f"add {base} and *.{base} by hand."
                )
            elif it.in_scope and re.search(r"\.\*$", candidate.split("/", 1)[0]):
                it.note = (
                    f"Not added: '{it.identifier}' means every top-level domain. Add the ones "
                    "the program lists (e.g. example.com, example.de) by hand."
                )
            continue
        it.pattern = _path_prefix(v["pattern"], it.in_scope)
        if re.search(r"[?#]", candidate):
            it.note = "Dropped the ?query or #fragment part, which a scope rule can't match on."
        if it.in_scope and kind != "web":
            it.note = (
                f"Listed as {it.asset_type or 'other'} on the platform. Read the instruction and "
                "add it by hand if it's a web target you may test."
            )
            continue
        it.action = "in" if it.in_scope else "out"
        if it.action == "in" and it.bounty is False:
            no_bounty = "In scope, but not eligible for a bounty."
            it.note = f"{no_bounty} {it.note}".strip()
        # one key for every scheme, and for "/v2/" and "/v2/*"
        key = it.pattern.split("://", 1)[-1].rstrip("*/") or it.pattern
        prev = seen.get(key)
        if prev is not None:
            if prev.action == "in" and it.action == "out":
                prev.action, prev.note = (
                    "skip",
                    "Also listed as out of scope, and out of scope wins.",
                )
                seen[key] = it
            elif prev.action == "out" and it.action == "in":
                it.action, it.note = "skip", "Also listed as out of scope, and out of scope wins."
                continue
            else:
                it.action, it.note = "skip", "Listed twice."
                continue
        else:
            seen[key] = it
        if it.pattern in existing:
            it.existing = existing[it.pattern]
            it.action, it.note = "skip", f"Already a rule ({existing[it.pattern]})."
    return expanded


# --------------------------------------------------------------------------- policy hints

_RATE_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(?:requests?|reqs?|req)\s*(?:/|per)\s*(second|sec|s|minute|min)\b", re.I
)
_HEADER_RE = re.compile(
    r"\b(X-[A-Za-z0-9-]{2,40})\s*:\s*(<[^>\n]{1,40}>|\[[^\]\n]{1,40}\]|[^\s`'\"<>,;)]{1,80})"
)


def policy_suggestions(policy: str) -> dict:
    """Values the policy text seems to ask for. Shown as unticked suggestions, never applied."""
    out: dict = {"rate": None, "rate_text": "", "headers": []}
    if not policy:
        return out
    m = _RATE_RE.search(policy)
    if m:
        n = float(m.group(1))
        per_min = m.group(2).lower().startswith("m")
        out["rate"] = round(n / 60, 3) if per_min else n
        out["rate_text"] = m.group(0)
    seen = set()
    for name, value in _HEADER_RE.findall(policy):
        if name.lower() not in seen:
            seen.add(name.lower())
            placeholder = value[:1] in "<[" or "your" in value.lower()
            out["headers"].append(
                {
                    "name": name,
                    "value": "" if placeholder else value,
                    "hint": value if placeholder else "",
                }
            )
    return out


# --------------------------------------------------------------------------- live fetch


class ScopeImportError(Exception):
    """A fetch failed in a way the user can act on. The message never contains credentials."""


async def fetch_hackerone(
    handle: str, username: str, token: str, max_pages: int = 50
) -> ImportResult:
    import httpx

    handle = _handle_from(handle, "hackerone.com")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", handle):
        raise ScopeImportError(
            "That doesn't look like a HackerOne program handle (the part after hackerone.com/)."
        )
    base = "https://api.hackerone.com/v1/hackers/programs/" + handle
    auth = httpx.BasicAuth(username.strip(), token.strip())
    async with guard.platform_client() as c:
        try:
            prog = await c.get(base, auth=auth)
            _check(prog, "HackerOne")
            program = hackerone_program(prog.json())
            items: list[ImportItem] = []
            url = base + "/structured_scopes?page%5Bsize%5D=100"
            for _ in range(max_pages):
                r = await c.get(url, auth=auth)
                _check(r, "HackerOne")
                body = r.json()
                items += parse_hackerone_json(body)
                nxt = (body.get("links") or {}).get("next")
                if not nxt or not str(nxt).startswith("https://api.hackerone.com/"):
                    break
                url = nxt
        except guard.OutOfScopeError:
            raise ScopeImportError("The request was stopped by the guard.")
        except httpx.HTTPError as e:
            raise ScopeImportError(f"Couldn't reach HackerOne ({type(e).__name__}).")
    res = ImportResult("hackerone", program, items)
    res.suggestions = policy_suggestions(program.get("policy", ""))
    return res


async def fetch_bugcrowd(engagement: str, token: str, region: str = "us") -> ImportResult:
    import httpx

    eng = _handle_from(engagement, "bugcrowd.com", skip=("engagements",))
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", eng):
        raise ScopeImportError("That doesn't look like a Bugcrowd engagement id or code.")
    host = "hacker-api.eu.bugcrowd.net" if region == "eu" else "hacker-api.bugcrowd.com"
    tok = token.strip()
    header = tok if tok.lower().startswith("token ") else f"Token {tok}"
    headers = {"Authorization": header}
    async with guard.platform_client() as c:
        try:
            e = await c.get(f"https://{host}/v1/engagements/{eng}", headers=headers)
            _check(e, "Bugcrowd")
            program = bugcrowd_program(e.json())
            s = await c.get(f"https://{host}/v1/engagements/{eng}/scope", headers=headers)
            _check(s, "Bugcrowd")
            items = parse_bugcrowd_json(s.json())
        except guard.OutOfScopeError:
            raise ScopeImportError("The request was stopped by the guard.")
        except httpx.HTTPError as ex:
            raise ScopeImportError(f"Couldn't reach Bugcrowd ({type(ex).__name__}).")
    program["url"] = f"https://bugcrowd.com/engagements/{eng}"
    res = ImportResult("bugcrowd", program, items)
    res.suggestions = policy_suggestions(program.get("policy", ""))
    return res


def _handle_from(value: str, site: str, skip: tuple[str, ...] = ()) -> str:
    """A bare handle, or the first path segment of a link to the program page on the platform."""
    v = value.strip()
    if site in v:
        from urllib.parse import urlparse

        path = urlparse(v if "://" in v else "https://" + v).path
        parts = [p for p in path.split("/") if p and p not in skip]
        return parts[0] if parts else ""
    return v


def _check(r, name: str) -> None:
    if r.status_code == 599 and r.headers.get("x-mewtwo-dry-run"):
        raise ScopeImportError(
            "Dry-run is on, so nothing is fetched. Paste the scope export instead."
        )
    if r.status_code in (401, 403):
        raise ScopeImportError(
            f"{name} refused the credentials ({r.status_code}). Check the API username "
            "and token, and that your account can see this program."
        )
    if r.status_code == 404:
        raise ScopeImportError(
            f"{name} has no program by that name that your account can see (404)."
        )
    if r.status_code == 429:
        raise ScopeImportError(f"{name} is rate limiting requests (429). Try again in a minute.")
    if r.status_code >= 400:
        raise ScopeImportError(f"{name} answered {r.status_code}.")


# --------------------------------------------------------------------------- paste


def parse_text(platform: str, text: str) -> ImportResult:
    text = (text or "").strip()
    if not text:
        raise ValueError("Paste or upload a scope export first.")
    program: dict = {}
    if text[:1] in "[{":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"That JSON doesn't parse (line {e.lineno}).")
        if platform == "hackerone":
            items = parse_hackerone_json(data)
            if isinstance(data, dict) and isinstance(data.get("data"), dict):
                program = hackerone_program(data)
        else:
            items = parse_bugcrowd_json(data)
    elif platform == "hackerone":
        items = parse_hackerone_csv(text)
    else:
        raise ValueError(
            "For Bugcrowd, paste the JSON from its API, or use Paste a list for plain targets."
        )
    res = ImportResult(platform, program, items)
    res.suggestions = policy_suggestions(program.get("policy", ""))
    return res

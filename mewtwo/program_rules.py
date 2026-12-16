"""Program rules (rate limit, required headers, ineligible vuln classes, notes) for a workspace.

One place to read, validate and save them, used by `mewtwo program set` and by the dashboard, so
both write exactly the same row that `guard.load_policy` reads.
"""

from __future__ import annotations

import json
import re

_UNSET = object()

# RFC 9110 token characters for a header name.
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
# Headers the HTTP client manages itself; letting a program profile set them breaks requests.
_RESERVED = {
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "expect",
    "proxy-connection",
}
# Header names whose values look like credentials: the dashboard shows them masked.
_SENSITIVE = re.compile(r"auth|cookie|token|secret|session|passw|api[-_]?key|x-api", re.I)

MAX_RATE = 1000.0


def is_sensitive(name: str) -> bool:
    return bool(_SENSITIVE.search(name))


def validate_header(name: str, value: str) -> tuple[str, str]:
    name = (name or "").strip()
    value = (value or "").strip()
    if not name:
        raise ValueError("A header needs a name, e.g. X-Bug-Bounty.")
    if not _HEADER_NAME.match(name):
        raise ValueError(f"{name!r} isn't a valid header name (letters, digits and - only).")
    if name.lower() in _RESERVED:
        raise ValueError(f"{name} is set by the HTTP client and can't be a program header.")
    if "\r" in value or "\n" in value:
        raise ValueError(f"The value for {name} can't contain line breaks.")
    if not value:
        raise ValueError(f"Give {name} a value, e.g. your platform handle.")
    return name, value


def parse_header_line(line: str) -> tuple[str, str]:
    if ":" not in line:
        raise ValueError(f"header must look like 'Name: value', got {line!r}")
    k, v = line.split(":", 1)
    return validate_header(k, v)


def validate_rate(rate) -> float | None:
    if rate is None or rate == "":
        return None
    try:
        r = float(rate)
    except (TypeError, ValueError):
        raise ValueError("The rate limit must be a number of requests per second.")
    if not 0 < r <= MAX_RATE:
        raise ValueError(
            f"The rate limit must be more than 0 and at most {MAX_RATE:g} requests per second."
        )
    return r


def get_program(db, target_id: str) -> dict:
    rows = (
        list(db["program"].rows_where("target_id = ?", [target_id]))
        if "program" in db.table_names()
        else []
    )
    row = rows[0] if rows else {}
    return {
        "rate_limit": row.get("rate_limit"),
        "headers": json.loads(row.get("headers") or "{}"),
        "excluded_vulns": json.loads(row.get("excluded_vulns") or "[]"),
        "notes": row.get("notes") or "",
    }


def save_program(
    db,
    target_id: str,
    *,
    rate=_UNSET,
    headers: dict | None = None,
    replace_headers: bool = False,
    excluded: list[str] | None = None,
    replace_excluded: bool = False,
    notes: str | None = None,
) -> dict:
    """Validate and save. ``rate=None`` clears the rate back to the default; leaving it out
    keeps it.
    Headers and excluded vulns are merged into what is stored unless ``replace_*`` is set."""
    cur = get_program(db, target_id)
    if rate is not _UNSET:
        cur["rate_limit"] = validate_rate(rate)
    if headers is not None:
        clean = dict(validate_header(k, v) for k, v in headers.items())
        lowered = [k.lower() for k in clean]
        if len(set(lowered)) != len(lowered):
            raise ValueError("Each header can only be listed once.")
        if replace_headers:
            cur["headers"] = clean
        else:
            for k, v in clean.items():
                for old in [o for o in cur["headers"] if o.lower() == k.lower()]:
                    del cur["headers"][old]
                cur["headers"][k] = v
    if excluded is not None:
        items = [e.strip() for e in excluded if e and e.strip()]
        cur["excluded_vulns"] = sorted(
            set(items) if replace_excluded else set(cur["excluded_vulns"]) | set(items)
        )
    if notes is not None:
        cur["notes"] = notes.strip()
    db["program"].upsert(
        {
            "target_id": target_id,
            "rate_limit": cur["rate_limit"],
            "headers": json.dumps(cur["headers"]),
            "excluded_vulns": json.dumps(cur["excluded_vulns"]),
            "notes": cur["notes"],
        },
        pk="target_id",
    )
    return cur

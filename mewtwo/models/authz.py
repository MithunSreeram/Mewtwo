"""Object references for the cross-account id-swap probe (BOLA / IDOR, v1.6).

Where the authorization *matrix* (``modules/authz/matrix.py``) replays already-captured traffic as
other identities, the id-swap probe is active: it takes the objects two test accounts each *own* and
has each account try to read the *other's* object. A success is broken object-level authorization
(BOLA) — account A reading account B's record by swapping the id in the request.

An :class:`ObjectRef` is one such object: the URL that returns it (the object id and all) and the
test account that legitimately owns it. The probe only ever reads these URLs (GET/HEAD): it compares
another account's response to the owner's, it never writes, so a second account's data is *compared*,
never changed. Nothing here sends a request — that is the probe's job, through the scope guard.
"""

from __future__ import annotations

import uuid
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

# Only safe, side-effect-free methods are ever sent by the probe. This is the non-destructive line:
# an object reference that names any other method is rejected before it can be stored or sent.
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class ObjectRef(BaseModel):
    """One object a test account owns, by the URL that returns it. Stored per target in the DB."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    target_id: str
    owner: str                 # the test account (an auth/authz identity name) that owns this object
    url: str                   # the full URL that returns the object (its id included)
    label: str = ""            # a human label, e.g. "alice's order"
    method: str = "GET"        # only safe methods are ever sent; stored for clarity
    discovered: bool = False   # True if found from captured traffic, False if registered by hand

    def template(self) -> str:
        """The path with no query — groups objects of the same endpoint across accounts."""
        return urlsplit(self.url).path or "/"

    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower()

    def is_safe(self) -> bool:
        return self.method.upper() in SAFE_METHODS

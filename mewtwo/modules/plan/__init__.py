"""Planning layer (v1.5) — the read-only brain between surface mapping and hunt explore.

Lifted from Decepticon's OPPLAN: turn the mapped attack surface into a small dependency-ordered
graph of bounded, non-destructive proof-of-concept objectives, and hand ``hunt explore`` a
ready-ordered frontier instead of a flat list of vectors.

The plan only proposes *order*. It never picks a URL or sends a request: every objective names an
existing ``AttackVector`` id, Mewtwo builds the URL from that vector's own host and path, and the
scope guard, the non-destructive denylist and the request caps in ``hunt/explore.py`` stay the only
enforcement, re-checked on every request. Readiness never grants scope or tool authorization.
"""

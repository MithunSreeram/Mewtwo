"""Attack graph (v1.1): everything Mewtwo knows about a target, as nodes and edges.

Built on demand from the workspace DB (no extra tables, never stale). It sends no traffic. Secret *values* never
enter the graph: a leaked key is a node with its type and where it was found, nothing more.

Node kinds : target, host, port, tech, endpoint, param, secret, identity, finding, idea
Edge kinds : HAS_HOST, OPEN_PORT, RUNS, EXPOSES, TAKES, LEAKS_FROM, LEAKED_ON, ACCESS (verdict), AFFECTS, ABOUT

`chains()` walks the graph with a few hunter rules and returns ranked attack-chain candidates: things worth testing
by hand, with the path that led there. They are hypotheses, not findings.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..app.model import endpoints, template_path

WEB_PORTS = {80, 443, 8080, 8443}
OPEN_FINDING = {"draft", "confirmed", "reported", "accepted"}
SEV_SCORE = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}


@dataclass
class Graph:
    nodes: dict[str, dict] = field(default_factory=dict)
    edges: list[tuple[str, str, str, dict]] = field(default_factory=list)
    # Indexes so out()/into()/of_kind() are O(degree)/O(kind) instead of scanning every edge/node.
    # chains() hits these thousands of times on a real target, so the quadratic version does not scale.
    _out: dict[str, list[tuple[str, str, dict]]] = field(default_factory=lambda: defaultdict(list))
    _in: dict[str, list[tuple[str, str, dict]]] = field(default_factory=lambda: defaultdict(list))
    _by_kind: dict[str, list[dict]] = field(default_factory=lambda: defaultdict(list))

    def node(self, nid: str, kind: str, label: str, **props) -> str:
        if nid not in self.nodes:
            node = {"id": nid, "kind": kind, "label": label, **props}
            self.nodes[nid] = node
            self._by_kind[kind].append(node)   # stores the dict by reference; later updates are seen here too
        else:
            self.nodes[nid].update({k: v for k, v in props.items() if v not in (None, "", [])})
        return nid

    def edge(self, src: str, rel: str, dst: str, **props) -> None:
        self.edges.append((src, rel, dst, props))
        self._out[src].append((rel, dst, props))
        self._in[dst].append((rel, src, props))

    def out(self, nid: str, rel: str | None = None) -> list[tuple[str, str, dict]]:
        return [e for e in self._out.get(nid, ()) if rel is None or e[0] == rel]

    def into(self, nid: str, rel: str | None = None) -> list[tuple[str, str, dict]]:
        return [e for e in self._in.get(nid, ()) if rel is None or e[0] == rel]

    def of_kind(self, kind: str) -> list[dict]:
        return self._by_kind.get(kind, [])

    def stats(self) -> dict:
        kinds = {k: len(v) for k, v in self._by_kind.items() if v}
        rels: dict[str, int] = defaultdict(int)
        for _, r, _, _ in self.edges:
            rels[r] += 1
        return {"nodes": kinds, "edges": dict(rels)}


def _rows(db, table: str, target_id: str) -> list[dict]:
    if table not in db.table_names():
        return []
    return [dict(r) for r in db[table].rows_where("target_id = ?", [target_id])]


def _host_of(url: str) -> str:
    return (urlparse(url or "").hostname or "").lower()


def _ep_id(method: str, host: str, template: str) -> str:
    return f"ep:{method} {host}{template}"


def build(db, target_id: str) -> Graph:
    g = Graph()
    target = next((dict(r) for r in db["targets"].rows_where("id = ?", [target_id])), {"name": target_id})
    root = g.node("target", "target", target.get("name") or "target", root_domain=target.get("root_domain") or "")

    linked_hosts: set[str] = set()

    def host(h: str, **props) -> str:
        nid = g.node(f"host:{h}", "host", h, **props)
        if nid not in linked_hosts:
            linked_hosts.add(nid)
            g.edge(root, "HAS_HOST", nid)
        return nid

    for r in _rows(db, "subdomains", target_id):
        host(r["hostname"].lower(), alive=bool(r.get("is_alive")), status=r.get("status_code"))

    for r in _rows(db, "ports", target_id):
        h = host(r["host"].lower())
        pid = g.node(f"port:{r['host'].lower()}:{r['port']}", "port", f"{r['port']}/{r.get('protocol') or 'tcp'}",
                     port=r["port"], service=r.get("service") or "", version=r.get("version") or "")
        g.edge(h, "OPEN_PORT", pid)

    for r in _rows(db, "technologies", target_id):
        h = host(r["host"].lower())
        name = f"{r['name']} {r.get('version') or ''}".strip()
        tid = g.node(f"tech:{r['host'].lower()}|{name}", "tech", name, version=r.get("version") or "",
                     category=r.get("category") or "")
        g.edge(h, "RUNS", tid)

    # endpoints from the app model (traffic + JS routes), with their params
    ep_by_key: dict[tuple[str, str], list[str]] = defaultdict(list)     # (host, template) -> endpoint ids
    for e in endpoints(db, target_id):
        if not e["in_scope"]:
            continue
        h = host(e["host"])
        eid = g.node(_ep_id(e["method"], e["host"], e["template"]), "endpoint", f"{e['method']} {e['template']}",
                     host=e["host"], template=e["template"], method=e["method"], visited=e["visited"],
                     seen_as=e["sessions"], id_params=e["id_params"], statuses=e["statuses"])
        g.edge(h, "EXPOSES", eid)
        ep_by_key[(e["host"], e["template"])].append(eid)
        for p in e["params"]:
            pid = g.node(f"param:{eid}|{p}", "param", p, object_ref=p in e["id_params"])
            g.edge(eid, "TAKES", pid)

    # leaked secrets: type + source only, never the value
    for r in _rows(db, "js_secrets", target_id):
        if r["secret_type"] == "endpoint":
            continue
        h = host(_host_of(r["source_url"]))
        sid = g.node(f"secret:{r['id']}", "secret", r["secret_type"], source=r["source_url"],
                     confidence=r.get("confidence") or "")
        g.edge(sid, "LEAKED_ON", h)

    # identities and what they could reach (authz matrix)
    for r in _rows(db, "authz_results", target_id):
        who = g.node(f"id:{r['session']}", "identity", r["session"])
        h = _host_of(r["url"])
        eid = _ep_id(r["method"], h, r["template"])
        if eid not in g.nodes:
            g.edge(host(h), "EXPOSES", g.node(eid, "endpoint", f"{r['method']} {r['template']}", host=h,
                                              template=r["template"], method=r["method"], visited=True))
        g.edge(who, "ACCESS", eid, verdict=r["verdict"], owner=r.get("owner") or "", detail=r.get("detail") or "")

    # findings attach to the endpoint they were found on
    for r in _rows(db, "findings", target_id):
        fid = g.node(f"finding:{r['id']}", "finding", r["title"], vuln_class=r.get("vuln_class") or "",
                     severity=(r.get("severity") or "").lower(), status=(r.get("status") or "").lower())
        u = urlparse(r.get("url") or "")
        h = (u.hostname or "").lower()
        if not h:
            continue
        targets = ep_by_key.get((h, template_path(u.path or "/")))
        if not targets:
            eid = g.node(_ep_id("?", h, template_path(u.path or "/")), "endpoint", f"? {template_path(u.path or '/')}",
                         host=h, template=template_path(u.path or "/"), method="?", visited=True)
            g.edge(host(h), "EXPOSES", eid)
            targets = [eid]
        for eid in targets:
            g.edge(fid, "AFFECTS", eid, parameter=r.get("parameter") or "")

    for r in _rows(db, "ideas", target_id):
        iid = g.node(f"idea:{r['id']}", "idea", r["hypothesis"], status=r["status"], priority=r["priority"])
        ep = (r.get("endpoint") or "").strip()
        if ep:
            for n in g.of_kind("endpoint"):
                if n["label"] == ep or n["template"] == ep.split(" ", 1)[-1]:
                    g.edge(iid, "ABOUT", n["id"])
    return g


# ---------------------------------------------------------------------------
# Attack chains: hunter rules over the graph
# ---------------------------------------------------------------------------

def _host_endpoints(g: Graph, hid: str) -> list[dict]:
    return [g.nodes[d] for _, d, _ in g.out(hid, "EXPOSES")]


def chains(g: Graph) -> list[dict]:
    out: list[dict] = []

    def add(score: int, title: str, path: list[str], why: str, test: str):
        out.append({"score": score, "title": title, "path": [g.nodes[p]["label"] for p in path], "ids": path,
                    "why": why, "test": test})

    # 1. Broken object-level authorization: another identity got the owner's exact response
    for ident in g.of_kind("identity"):
        for _, eid, p in g.out(ident["id"], "ACCESS"):
            if p.get("verdict") == "same" and p.get("owner") and p["owner"] != ident["label"]:
                ep = g.nodes[eid]
                has_f = bool(g.into(eid, "AFFECTS"))
                add(9 if ep.get("id_params") else 7,
                    f"{ident['label']} reads {p['owner']}'s data on {ep['label']}",
                    [ident["id"], eid],
                    f"authz replay: identical response as {ident['label']} ({p.get('detail', '')})"
                    + ("; already a finding" if has_f else ""),
                    "Confirm by hand with two real accounts, then try write methods (PUT/PATCH/DELETE) on the same "
                    "object.")

    # 2. A leaked credential on a host with an attack surface
    for sec in g.of_kind("secret"):
        for _, hid, _ in g.out(sec["id"], "LEAKED_ON"):
            eps = _host_endpoints(g, hid)
            add(8 if eps else 5, f"Leaked {sec['label']} on {g.nodes[hid]['label']}",
                [sec["id"], hid] + [e["id"] for e in eps[:3]],
                f"found in {sec.get('source', '')}; {len(eps)} endpoint(s) on the same host",
                "Check what the key can do with a read-only call. Never use it to change data; report the exposure.")

    # 3. A finding as a stepping stone to other endpoints on the same host
    for f in g.of_kind("finding"):
        if f.get("status") and f["status"] not in OPEN_FINDING:
            continue
        for _, eid, _ in g.out(f["id"], "AFFECTS"):
            hid = next((s for _, s, _ in g.into(eid, "EXPOSES")), None)
            if not hid:
                continue
            vc = (f.get("vuln_class") or "").lower()
            others = [e for e in _host_endpoints(g, hid) if e["id"] != eid]
            authed = [e for e in others if e.get("seen_as")]
            if vc in ("xss", "stored_xss", "reflected_xss") and authed:
                add(8, f"{f['label']} → act as the victim on {len(authed)} logged-in endpoint(s)",
                    [f["id"], eid, authed[0]["id"]],
                    "same-origin XSS can call any endpoint the victim's session can reach",
                    f"Show impact with a harmless read of {authed[0]['label']} (no account changes).")
            if vc == "ssrf":
                internal = [g.nodes[d] for n in g.of_kind("host") for _, d, _ in g.out(n["id"], "OPEN_PORT")
                            if g.nodes[d].get("port") not in WEB_PORTS]
                add(9 if internal else 7, f"{f['label']} → reach internal services",
                    [f["id"], eid] + [p["id"] for p in internal[:3]],
                    f"{len(internal)} non-web port(s) known; cloud metadata is the usual next hop",
                    "Try the metadata endpoint and the non-web ports through the SSRF; stop at proof of access.")
            if vc in ("idor", "bola", "broken_access_control"):
                same_shape = [e for e in others if e.get("id_params")]
                if same_shape:
                    add(7, f"{f['label']} → same pattern on {len(same_shape)} other ID endpoint(s)",
                        [f["id"], eid, same_shape[0]["id"]],
                        "access-control bugs repeat across endpoints built by the same team",
                        "Run mewtwo authz run on the listed endpoints.")

    # 4. Hidden routes: from JS, never visited, take an object reference
    for e in g.of_kind("endpoint"):
        if not e.get("visited") and "{" in (e.get("template") or ""):
            hid = next((s for _, s, _ in g.into(e["id"], "EXPOSES")), None)
            add(6, f"Unvisited route {e['template']} takes an object ID", [hid, e["id"]] if hid else [e["id"]],
                "seen only in JavaScript: often an admin or legacy path with weaker checks",
                "Request it as each identity and compare (mewtwo authz run once it is in traffic).")

    # 5. Exposed non-web service with a version banner
    for h in g.of_kind("host"):
        for _, pid, _ in g.out(h["id"], "OPEN_PORT"):
            p = g.nodes[pid]
            if p.get("port") not in WEB_PORTS and p.get("version"):
                add(5, f"{p.get('service') or 'service'} {p['version']} exposed on {h['label']}:{p['port']}",
                    [h["id"], pid], "versioned service reachable from the internet",
                    "Look the exact version up in the vendor advisories / NVD before testing; check program scope "
                    "covers non-web ports.")

    # existing ideas on the same endpoint lower the priority a little (already on your board)
    for c in out:
        if any(g.into(i, "ABOUT") for i in c["ids"] if i in g.nodes):
            c["score"] -= 1
            c["why"] += "; already on the ideas board"
    out.sort(key=lambda c: -c["score"])
    return out


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def _q(s) -> str:
    return json.dumps("" if s is None else str(s))


def to_json(g: Graph) -> str:
    return json.dumps({"nodes": list(g.nodes.values()),
                       "edges": [{"from": s, "rel": r, "to": d, **p} for s, r, d, p in g.edges]}, indent=1)


def to_cypher(g: Graph) -> str:
    """Neo4j import script: paste into the Neo4j browser or `cypher-shell -f graph.cypher`."""
    lines = ["// Mewtwo attack graph. Nodes keyed by mid; re-running is idempotent."]
    for n in g.nodes.values():
        label = n["kind"].capitalize()
        props = ", ".join(f"n.{k} = {_q(v) if not isinstance(v, (int, float, bool)) else json.dumps(v)}"
                          for k, v in n.items() if k not in ("id", "kind") and not isinstance(v, (list, dict)))
        lines.append(f"MERGE (n:{label} {{mid: {_q(n['id'])}}})" + (f" SET {props};" if props else ";"))
    for s, r, d, p in g.edges:
        props = ", ".join(f"{k}: {_q(v)}" for k, v in p.items())
        lines.append(f"MATCH (a {{mid: {_q(s)}}}), (b {{mid: {_q(d)}}}) MERGE (a)-[:{r}"
                     + (f" {{{props}}}" if props else "") + "]->(b);")
    return "\n".join(lines) + "\n"


_DOT_COLORS = {"target": "#ff4fd8", "host": "#b388ff", "endpoint": "#7aa2ff", "param": "#9aa5b1",
               "finding": "#ff5555", "secret": "#ffb86c", "identity": "#50fa7b", "port": "#8be9fd",
               "tech": "#f1fa8c", "idea": "#bd93f9"}


def to_dot(g: Graph) -> str:
    """Graphviz: `dot -Tsvg graph.dot -o graph.svg`."""
    lines = ["digraph mewtwo {", '  rankdir=LR; bgcolor="#1e1b24";',
             '  node [style=filled, fontname="monospace", fontsize=10, shape=box];',
             '  edge [color="#6a44b0", fontcolor="#b388ff", fontsize=8];']
    for n in g.nodes.values():
        lines.append(f"  {_q(n['id'])} [label={_q(n['label'][:60])}, fillcolor={_q(_DOT_COLORS.get(n['kind'], '#ccc'))}];")
    for s, r, d, p in g.edges:
        lab = r + (f"\\n{p['verdict']}" if p.get("verdict") else "")
        lines.append(f"  {_q(s)} -> {_q(d)} [label=\"{lab}\"];")
    return "\n".join(lines) + "\n}\n"

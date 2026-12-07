"""mewtwo graph — the attack graph: what connects to what, and which chains are worth testing."""

from __future__ import annotations

from pathlib import Path

import click
from rich.table import Table
from rich.tree import Tree

from ... import config
from ...db import get_db
from ...utils.console import console, info, success
from . import build as gb


def _graph():
    db = get_db(config.db_path())
    targets = list(db["targets"].rows)
    if not targets:
        raise click.ClickException("No target in workspace. Run: mewtwo init <name>")
    return gb.build(db, targets[0]["id"])


@click.group("graph", invoke_without_command=True)
@click.pass_context
def graph_group(ctx):
    """Attack graph built from everything stored. `mewtwo graph` shows a summary. Sends no traffic."""
    if ctx.invoked_subcommand:
        return
    g = _graph()
    s = g.stats()
    if len(g.nodes) <= 1:
        info("Graph is empty. Run recon or import traffic first (mewtwo recon run / mewtwo app import).")
        return
    t = Table("Nodes", "#", "Edges", "#")
    nodes, edges = sorted(s["nodes"].items()), sorted(s["edges"].items())
    for i in range(max(len(nodes), len(edges))):
        n = nodes[i] if i < len(nodes) else ("", "")
        e = edges[i] if i < len(edges) else ("", "")
        t.add_row(n[0], str(n[1]), e[0], str(e[1]))
    console.print(t)
    c = gb.chains(g)
    info(f"{len(c)} attack-chain candidate(s). See them: mewtwo graph chains")


@graph_group.command("chains")
@click.option("--top", default=15, show_default=True)
def graph_chains(top):
    """Ranked attack-chain candidates: hypotheses to test by hand, with the path behind each."""
    c = gb.chains(_graph())[:top]
    if not c:
        info("No chains yet. More data helps: authz run, recon ports/tech, findings.")
        return
    for i, ch in enumerate(c, 1):
        console.print(f"[bold #ff4fd8]{i}.[/] [bold]{ch['title']}[/]  [dim](score {ch['score']})[/dim]")
        console.print("   [#b388ff]" + "  →  ".join(ch["path"]) + "[/]")
        console.print(f"   [dim]why:[/dim] {ch['why']}")
        console.print(f"   [dim]test:[/dim] {ch['test']}\n")


@graph_group.command("show")
@click.argument("query")
def graph_show(query):
    """Neighbours of the nodes whose label contains QUERY (e.g. a host or /api/orders)."""
    g = _graph()
    hits = [n for n in g.nodes.values() if query.lower() in n["label"].lower()][:10]
    if not hits:
        raise click.ClickException(f"No node matches {query!r}")
    for n in hits:
        tree = Tree(f"[bold #ff4fd8]{n['kind']}[/] {n['label']}")
        for rel, d, p in g.out(n["id"]):
            extra = f" [dim]{p['verdict']}[/dim]" if p.get("verdict") else ""
            tree.add(f"[#b388ff]{rel} →[/] {g.nodes[d]['kind']}: {g.nodes[d]['label']}{extra}")
        for rel, s, p in g.into(n["id"]):
            extra = f" [dim]{p['verdict']}[/dim]" if p.get("verdict") else ""
            tree.add(f"[#6a44b0]← {rel}[/] {g.nodes[s]['kind']}: {g.nodes[s]['label']}{extra}")
        console.print(tree)


@graph_group.command("export")
@click.option("--format", "fmt", type=click.Choice(["json", "cypher", "dot"]), default="json", show_default=True)
@click.option("--output", "-o", type=click.Path(), default=None, help="File to write (default: stdout)")
def graph_export(fmt, output):
    """Export for Neo4j (cypher), Graphviz (dot) or anything else (json). Secret values are never included."""
    g = _graph()
    text = {"json": gb.to_json, "cypher": gb.to_cypher, "dot": gb.to_dot}[fmt](g)
    if output:
        Path(output).write_text(text)
        success(f"{len(g.nodes)} nodes, {len(g.edges)} edges → {output}")
    else:
        click.echo(text)

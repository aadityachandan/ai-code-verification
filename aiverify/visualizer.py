"""Interactive taint-flow graph (sources -> variables -> sinks) rendered with pyvis."""

from pyvis.network import Network

COLORS = {"source": "#ef4444", "sink": "#f59e0b", "var": "#6366f1"}
EDGE_COLORS = {"source": "#ef4444", "sink": "#f59e0b", "cross-file": "#22c55e"}


def _kind(node, edges):
    if any(e["from"] == node and e["type"] in ("source", "cross-file") for e in edges):
        return "source"
    if any(e["to"] == node and e["type"] == "sink" for e in edges) or "(line" in node:
        return "sink"
    return "var"


def flow_graph_html(edges, height="600px"):
    """Return a self-contained HTML page for the flow graph (no files written)."""
    net = Network(height=height, width="100%", directed=True, bgcolor="#0b1020",
                  font_color="white", cdn_resources="remote")
    # Left-to-right layout: a taint path reads as source -> variables -> sink.
    net.set_options("""{
      "layout": {"hierarchical": {"enabled": true, "direction": "LR", "sortMethod": "directed",
                                  "levelSeparation": 210, "nodeSpacing": 90}},
      "physics": {"enabled": false},
      "nodes": {"font": {"size": 20}, "margin": 10}
    }""")
    seen = set()
    for e in edges:
        for n in (e["from"], e["to"]):
            if n not in seen:
                k = _kind(n, edges)
                net.add_node(n, label=n, color=COLORS[k], shape="box" if k != "var" else "ellipse",
                             title=k)
                seen.add(n)
        net.add_edge(e["from"], e["to"], title=e["type"], color=EDGE_COLORS.get(e["type"], "#94a3b8"))
    return net.generate_html(notebook=False)


def generate_flow_graph(edges, path="flow_graph.html"):
    """Backward-compatible: write the graph to a file."""
    with open(path, "w", encoding="utf-8") as f:
        f.write(flow_graph_html(edges))

import json
import logging
import networkx as nx

log = logging.getLogger(__name__)


def export_graphml(G, path: str):
    for n, d in G.nodes(data=True):
        for k, v in list(d.items()):
            if not isinstance(v, (str, int, float, bool)):
                G.nodes[n][k] = str(v)
    nx.write_graphml(G, path)
    return path


def export_json(G, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(nx.node_link_data(G), f, ensure_ascii=False,
                  indent=2, default=str)
    return path


def export_mermaid(G, path: str):
    lines = ["graph LR"]
    style_map = {
        "router": "fill:#FF6B35,color:#fff",
        "server": "fill:#4CAF50,color:#fff",
        "switch": "fill:#F7C59F,color:#333",
        "workstation": "fill:#2196F3,color:#fff",
        "hub": "fill:#607D8B,color:#fff",
        "unknown": "fill:#9E9E9E,color:#fff",
    }
    ids = {}
    for i, (node, data) in enumerate(G.nodes(data=True)):
        nid = f"n{i}"
        ids[node] = nid
        label = data.get("hostname") or node
        lines.append(f'  {nid}["{label}<br/>{node}"]')
        t = data.get("device_type", "unknown")
        if t in style_map:
            lines.append(f"  style {nid} {style_map[t]}")
    for u, v in G.edges():
        if u in ids and v in ids:
            lines.append(f"  {ids[u]} --- {ids[v]}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path
"""Campaign graph. Samples are linked when they share a cert or a (non-allowlisted) domain."""
import networkx as nx
from sqlalchemy import select
from ..db import Indicator, Sample


def build(session) -> nx.Graph:
    g = nx.Graph()
    for s in session.scalars(select(Sample)):
        g.add_node(f"s:{s.id}", type="sample", label=s.sha256[:10], package=s.package, verdict=s.verdict)
    for i in session.scalars(select(Indicator).where(Indicator.kind.in_(["cert", "domain"]))):
        if i.sample_id is None:
            continue
        n = f"{i.kind[0]}:{i.value}"
        g.add_node(n, type=i.kind, label=i.value[:40])
        g.add_edge(f"s:{i.sample_id}", n)
    return g


def campaigns(session, min_samples: int = 2) -> list[dict]:
    g = build(session)
    out = []
    for k, comp in enumerate(nx.connected_components(g), 1):
        samples = [n for n in comp if n.startswith("s:")]
        if len(samples) < min_samples:
            continue
        sub = g.subgraph(comp)
        out.append({
            "id": k, "sample_count": len(samples),
            "shared": [g.nodes[n]["label"] for n in comp if not n.startswith("s:")][:8],
            "nodes": [{"id": n, **sub.nodes[n]} for n in sub.nodes],
            "links": [{"source": a, "target": b} for a, b in sub.edges],
        })
    return sorted(out, key=lambda c: -c["sample_count"])

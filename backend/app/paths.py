from itertools import islice
import networkx as nx
from .lockfile import ROOT

def find_paths(graph, target, limit=50):
    """Simple (cycle-free) root->target paths, bounded. Returns (paths, truncated)."""
    relevant = nx.ancestors(graph, target) | {target}
    if ROOT not in relevant:
        return [], False
    found = list(islice(nx.all_simple_paths(graph.subgraph(relevant), ROOT, target), limit + 1))
    return sorted(found[:limit], key=len), len(found) > limit

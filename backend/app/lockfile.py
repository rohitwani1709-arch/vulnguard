"""Parse npm package-lock.json v2/v3. Nothing is installed or executed."""
import networkx as nx

ROOT = "<root>"

class LockfileError(ValueError):
    pass

def _resolve(packages, key, dep):
    """npm resolution: nearest node_modules, walking up from the requester."""
    while True:
        candidate = f"{key}/node_modules/{dep}" if key else f"node_modules/{dep}"
        if candidate in packages:
            return candidate
        if not key:
            return None
        key = key.rsplit("/node_modules/", 1)[0] if "/node_modules/" in key else ""

def parse(lock):
    if not isinstance(lock, dict) or lock.get("lockfileVersion") not in (2, 3):
        raise LockfileError("Only package-lock.json v2 and v3 are supported")
    packages = lock.get("packages")
    if not isinstance(packages, dict) or "" not in packages:
        raise LockfileError("Missing 'packages' map or root entry")
    if not all(isinstance(e, dict) for e in packages.values()):
        raise LockfileError("Malformed package entry")

    graph, ids, skipped, warnings = nx.DiGraph(), {"": ROOT}, [], []
    graph.add_node(ROOT)
    for key, entry in packages.items():
        if not key:
            continue
        name = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
        version, url = entry.get("version"), str(entry.get("resolved", ""))
        if ("node_modules/" not in key or entry.get("link") or not version
                or (url and not url.startswith(("https://", "http://")))):
            skipped.append({"entry": key, "reason": "workspace, link, git, local or unversioned"})
            continue
        ids[key] = node = f"{name}@{version}"
        dev = bool(entry.get("dev"))
        if node in graph:  # production wins if any copy is production
            graph.nodes[node]["dev"] &= dev
        else:
            graph.add_node(node, name=name, version=version, dev=dev)

    for key, node in ids.items():
        entry = packages[key]
        optional = set(entry.get("optionalDependencies", {}))
        optional |= {d for d, m in entry.get("peerDependenciesMeta", {}).items() if m.get("optional")}
        fields = ["dependencies", "optionalDependencies", "peerDependencies"]
        if not key:
            fields.append("devDependencies")
        for dep in {d for f in fields for d in entry.get(f, {})}:
            target = _resolve(packages, key, dep)
            if target in ids:
                rng = next((entry[f][dep] for f in fields if dep in entry.get(f, {})), None)
                graph.add_edge(node, ids[target], range=rng)
            elif target is None and dep not in optional:
                warnings.append(f"{node}: dependency '{dep}' not found in lockfile")
    return graph, skipped, warnings

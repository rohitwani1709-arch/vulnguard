"""Remediation options from lockfile ranges + the npm registry. Never invents versions."""
import re
from urllib.parse import quote
import httpx
from .lockfile import ROOT
from .osv import _request, semver

REGISTRY_DOWN = "npm registry unavailable"
_TOKEN = re.compile(r"^(\^|~|>=|<=|>|<|=)?v?([0-9xX*]*(?:\.[0-9xX*]*){0,2})(?:-[\w.]+)?$")

def core(v):
    s = semver(v)
    return s[0] if s else None

def _test(op, text, v):
    parts = [None if p in ("", "x", "X", "*") else int(p) for p in text.split(".")]
    n = next((i for i, p in enumerate(parts) if p is None), len(parts))
    if n == 0:
        return True
    lo = tuple(parts[:n]) + (0,) * (3 - n)
    bump = lambda i: lo[:i] + (lo[i] + 1,) + (0,) * (2 - i)
    if op in (None, "="):
        return v == lo if n == 3 else lo <= v < bump(n - 1)
    if op == "~":
        return lo <= v < bump(1 if n >= 2 else 0)
    if op == "^":
        return lo <= v < bump(next((i for i in range(n) if parts[i]), n - 1))
    if op == ">=":
        return v >= lo
    if op == ">":
        return v > lo if n == 3 else v >= bump(n - 1)
    if op == "<=":
        return v <= lo if n == 3 else v < bump(n - 1)
    return v < lo

def satisfies(version, rng):
    """Common npm range syntax (^ ~ x-ranges, comparators, ranges, ||). Unknown syntax -> False."""
    s = semver(version)
    if not s or s[1] != (1,):  # unparsable or prerelease
        return False
    rng = re.sub(r"(\S+)\s+-\s+(\S+)", r">=\1 <=\2", rng.strip())
    rng = re.sub(r"(\^|~|>=|<=|>|<|=)\s+", r"\1", rng)
    for alt in rng.split("||"):
        matches = [_TOKEN.match(t) for t in (alt.split() or ["*"])]
        if all(matches) and all(_test(m[1], m[2], s[0]) for m in matches):
            return True
    return False

async def _versions(client, cache, name):
    if name not in cache:
        try:
            data = await _request(client, "GET", "https://registry.npmjs.org/" + quote(name, safe="@"),
                                  headers={"Accept": "application/vnd.npm.install-v1+json"})
            cache[name] = {v: {**m.get("peerDependencies", {}), **m.get("optionalDependencies", {}),
                               **m.get("dependencies", {})} for v, m in data["versions"].items()}
        except (httpx.HTTPError, ValueError, KeyError, AttributeError):
            cache[name] = None
    return cache[name]

async def plan(client, cache, graph, f, node):
    fix, name = f["fixed_version"], f["package"]
    if not fix:
        return [{"action": "MANUAL", "reason": "OSV reports no fixed version"}]
    major = lambda a, b: core(a)[0] != core(b)[0]
    options = []
    if graph.has_edge(ROOT, node):
        rng = graph.edges[ROOT, node].get("range")
        options.append({"action": "UPGRADE_DIRECT", "package": name, "to": fix,
                        "major_change": major(fix, f["version"]),
                        "package_json_range_admits_fix": satisfies(fix, rng) if rng else None,
                        "evidence": "OSV fixed version"})
    for parent in graph.predecessors(node):
        if parent == ROOT:
            continue
        rng = graph.edges[parent, node].get("range", "")
        pname, pver = graph.nodes[parent]["name"], graph.nodes[parent]["version"]
        if satisfies(fix, rng):
            options.append({"action": "UPDATE_LOCKFILE", "package": name, "parent": parent, "to": fix,
                            "evidence": f"{parent} declares {name} {rng}, which admits {fix}"})
            continue
        versions = await _versions(client, cache, pname)
        if versions is None:
            options.append({"action": "MANUAL", "parent": parent, "reason": REGISTRY_DOWN})
            continue
        later = sorted((v for v in versions if semver(v) and semver(v)[1] == (1,) and semver(v) > semver(pver)),
                       key=semver)
        pick = next((v for v in later if name not in versions[v] or satisfies(fix, versions[v][name])), None)
        if pick:
            dep = versions[pick].get(name)
            options.append({"action": "UPGRADE_PARENT", "parent": pname, "from": pver, "to": pick,
                            "major_change": major(pick, pver),
                            "evidence": f"registry: {pname}@{pick} " + (f"declares {name} {dep}" if dep else f"no longer depends on {name}"),
                            "note": "Compatibility beyond semver is not verified; run your tests."})
        else:
            options.append({"action": "MANUAL", "parent": parent,
                            "reason": f"no later {pname} version declares a range admitting {fix}"})
    return options or [{"action": "MANUAL", "reason": "no remediation path found"}]

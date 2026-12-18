"""Before/after comparison and model-based fix simulation."""
import copy
from .lockfile import ROOT, parse
from .osv import semver
from .remediation import satisfies
from .scanner import scan

NOTE = ("MODEL_SIMULATION: versions were swapped inside the existing tree and rescanned against OSV. "
        "Nothing was installed, and the new version's own dependencies are assumed unchanged. For a parent "
        "upgrade, generate a real lockfile and verify it with /api/compare.")

def _keys(r):
    return {(f["package"], f["version"], f["id"]) for f in r["findings"]}

def _stats(r):
    return {"packages": r["package_count"], "vulnerable_packages": len({(f["package"], f["version"]) for f in r["findings"]}),
            "critical_or_high": sum(f["severity"] in ("CRITICAL", "HIGH") for f in r["findings"]),
            "vulnerable_paths": sum(f["path_count"] for f in r["findings"])}

def _versions(result):
    out = {}
    for n in result["packages"]:
        name, version = n.rsplit("@", 1)
        out.setdefault(name, set()).add(version)
    return out

async def compare(before, after, client):
    return diff(await scan(before, client), await scan(after, client))

def diff(rb, ra):
    """Pure comparison of two scan results (fresh or stored)."""
    vb, va = _versions(rb), _versions(ra)
    pk = {"ADDED": [], "REMOVED": [], "UPGRADED": [], "DOWNGRADED": [], "CHANGED": [], "UNCHANGED": 0}
    for name in sorted(set(vb) | set(va)):
        if name not in vb: pk["ADDED"].append(name)
        elif name not in va: pk["REMOVED"].append(name)
        elif vb[name] == va[name]: pk["UNCHANGED"] += 1
        else:
            hi_b, hi_a = max(map(semver, vb[name])), max(map(semver, va[name]))
            pk["UPGRADED" if hi_a > hi_b else "DOWNGRADED" if hi_a < hi_b else "CHANGED"].append(name)
    kb, ka = _keys(rb), _keys(ra)
    ab, aa = {k[::2] for k in kb}, {k[::2] for k in ka}
    return {"packages": pk, "before": _stats(rb), "after": _stats(ra),
            "vulnerabilities": {"removed": sorted(kb - ka), "introduced": sorted(ka - kb), "remaining": sorted(kb & ka)},
            # advisory-level view (version ignored): an upgrade to another affected version is not a fix
            "advisories": {"fixed": sorted(ab - aa), "new": sorted(aa - ab), "still_present": sorted(ab & aa)},
            "incomplete": any(r["status"] == "FAILED" or r["unchecked"] for r in (rb, ra))}

async def simulate(lock, changes, client):
    graph, modified, conflicts = parse(lock)[0], copy.deepcopy(lock), []
    for c in changes:
        found = False
        for key, entry in modified["packages"].items():
            if key and entry.get("version") and (entry.get("name") or key.rsplit("node_modules/", 1)[-1]) == c["name"]:
                entry["version"] = c["version"]
                entry.pop("resolved", None); entry.pop("integrity", None)
                found = True
        if not found:
            return {"status": "SIMULATION INCOMPLETE", "reason": f"{c['name']} is not in the lockfile", "note": NOTE}
        for n, d in graph.nodes(data=True):
            for p in (graph.predecessors(n) if d.get("name") == c["name"] else []):
                rng = graph.edges[p, n].get("range")
                if rng and not satisfies(c["version"], rng):
                    conflicts.append({"package": c["name"], "proposed": c["version"], "required_by": p, "declared_range": rng})
    diff = await compare(lock, modified, client)
    v = diff["advisories"]
    status = ("VERSION CONSTRAINT CONFLICT" if conflicts else "SIMULATION INCOMPLETE" if diff["incomplete"]
              else "NEW VULNERABILITY INTRODUCED" if v["new"]
              else "VULNERABILITY STILL PRESENT" if not v["fixed"]
              else "FIX PARTIALLY REMOVES PATHS" if v["still_present"] else "FIX EXPECTED TO REMOVE FINDING")
    return {"status": status, "conflicts": conflicts, "comparison": diff, "note": NOTE}

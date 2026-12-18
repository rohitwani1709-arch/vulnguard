import asyncio, json, sys
import httpx
from . import intel, osv, remediation
from .priority import prioritise, severity, sort_key
from .lockfile import ROOT, parse
from .paths import find_paths

async def scan(lock, client):
    graph, skipped, warnings = parse(lock)
    nodes = {(d["name"], d["version"]): n for n, d in graph.nodes(data=True) if n != ROOT}
    hits, failed = await osv.match(client, list(nodes))
    ids = sorted({i for found in hits.values() for i in found})
    gate = asyncio.Semaphore(10)
    async def get(i):
        async with gate:
            return i, await osv.details(client, i)
    vulns = dict(await asyncio.gather(*map(get, ids)))

    findings = []
    for (name, version), found in hits.items():
        if not found:
            continue
        node = nodes[(name, version)]
        paths, truncated = find_paths(graph, node)
        for i in found:
            v = vulns[i]
            fix = osv.fixed_version(v, name, version)
            findings.append({
                "package": name, "version": version, "id": i,
                "summary": (v or {}).get("summary"),
                "aliases": (v or {}).get("aliases", []),
                **dict(zip(("cvss", "severity"), severity(v))),
                "fixed_version": fix,
                "details_status": "OK" if v else "FAILED",
                "direct": graph.has_edge(ROOT, node),
                "scope": "development" if graph.nodes[node]["dev"] else "production",
                "paths": [p[1:] for p in paths], "paths_truncated": truncated,
                "path_count": len(paths),
                "depth": len(paths[0]) - 1 if paths else None,
            })

    for f in findings:
        f["cves"] = sorted({x for x in [f["id"], *f["aliases"]] if x.startswith("CVE-")})
    cves = sorted({c for f in findings for c in f["cves"]})
    catalog, released = await intel.kev(client) if cves else (set(), None)
    scores, epss_ok = await intel.epss(client, cves)
    for f in findings:
        known = [scores[c] for c in f["cves"] if c in scores]
        best = max(known, key=lambda r: r["epss"], default={})
        f["epss"], f["epss_percentile"] = best.get("epss"), best.get("percentile")
        f["epss_date"] = best.get("date")
        f["kev"] = None if catalog is None or not f["cves"] else any(c in catalog for c in f["cves"])
        f["priority"], f["priority_reason"] = prioritise(f)
        if f["id"].startswith("MAL-"):
            f["priority"], f["priority_reason"] = "P0", "OSV malicious-package record; urgent human review"
    findings.sort(key=sort_key)
    intel_ok = epss_ok and catalog is not None

    cache = {}
    plans = await asyncio.gather(*(remediation.plan(client, cache, graph, f, nodes[(f["package"], f["version"])])
                                   for f in findings))
    for f, options in zip(findings, plans):
        f["remediation"] = options
    if any(o.get("reason") == remediation.REGISTRY_DOWN for f in findings for o in f["remediation"]):
        warnings.append("npm registry unavailable: some remediation options could not be computed")

    if nodes and len(failed) == len(nodes):
        status = "FAILED"
    elif not intel_ok or failed or skipped or warnings or None in vulns.values():
        status = "PARTIAL"
    else:
        status = "COMPLETE"
    return {"status": status, "package_count": len(nodes), "packages": sorted(nodes.values()),
            "kev_released": released,
            "findings": findings,
            "unchecked": [f"{n}@{v}" for n, v in failed],
            "skipped": skipped, "warnings": warnings,
            "edges": [list(e) for e in graph.edges]}

async def main(path):
    with open(path, encoding="utf-8") as f:
        lock = json.load(f)
    async with httpx.AsyncClient(timeout=20) as client:
        print(json.dumps(await scan(lock, client), indent=2))

if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))

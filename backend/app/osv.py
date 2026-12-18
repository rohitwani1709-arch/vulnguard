"""OSV matching. A failed query is never reported as clean."""
import asyncio, re
import httpx

API = "https://api.osv.dev/v1"

async def _request(client, method, url, **kw):
    for attempt in range(3):
        try:
            r = await client.request(method, url, **kw)
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError) as e:
            code = getattr(getattr(e, "response", None), "status_code", None)
            if attempt == 2 or (code and code < 500 and code != 429):
                raise
            await asyncio.sleep(0.5 * 2 ** attempt)

async def match(client, packages):
    """packages: [(name, version)] -> ({pkg: [ids]}, failed_set)"""
    hits, failed = {p: [] for p in packages}, set()
    pending = [(p, None) for p in packages]
    while pending:
        batch, pending = pending[:500], pending[500:]
        queries = [{"package": {"ecosystem": "npm", "name": n}, "version": v,
                    **({"page_token": t} if t else {})} for (n, v), t in batch]
        try:
            results = (await _request(client, "POST", f"{API}/querybatch",
                                      json={"queries": queries}))["results"]
            if len(results) != len(batch):
                raise ValueError("incomplete response")
        except (httpx.HTTPError, ValueError, KeyError):
            failed.update(p for p, _ in batch)
            continue
        for (pkg, _), result in zip(batch, results):
            hits[pkg] += [v["id"] for v in result.get("vulns", [])]
            if result.get("next_page_token"):
                pending.append((pkg, result["next_page_token"]))
    return hits, failed

async def details(client, vuln_id):
    try:
        return await _request(client, "GET", f"{API}/vulns/{vuln_id}")
    except (httpx.HTTPError, ValueError):
        return None

def semver(v):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?", v)
    if not m:
        return None
    pre = m[4]
    rank = (1,) if not pre else (0, tuple((0, int(x), "") if x.isdigit() else (1, 0, x)
                                          for x in pre.split(".")))
    return (int(m[1]), int(m[2]), int(m[3])), rank

def fixed_version(vuln, name, installed):
    """Fix for the affected range containing the installed version, else None."""
    current = semver(installed)
    for a in (vuln or {}).get("affected", []):
        pkg = a.get("package", {})
        if current is None or pkg.get("ecosystem") != "npm" or pkg.get("name") != name:
            continue
        for r in a.get("ranges", []):
            if r.get("type") != "SEMVER":
                continue
            inside = False
            for event in r.get("events", []):
                if "introduced" in event:
                    start = event["introduced"]
                    inside = start == "0" or current >= semver(start)
                elif inside and "fixed" in event:
                    if current < semver(event["fixed"]):
                        return event["fixed"]
                    inside = False
    return None

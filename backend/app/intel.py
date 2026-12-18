"""EPSS and CISA KEV enrichment. None means unknown, never zero or False."""
import time
import httpx
from .osv import _request

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_kev = {"at": 0.0, "ids": None, "released": None}

async def kev(client):
    """Returns (set of CVE ids or None, catalog release time). Cached 6 hours."""
    if _kev["ids"] is None or time.time() - _kev["at"] > 6 * 3600:
        try:
            data = await _request(client, "GET", KEV_URL)
            ids = {v["cveID"] for v in data["vulnerabilities"]}
            _kev.update(at=time.time(), ids=ids, released=data.get("dateReleased"))
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return None, None  # never silently use a stale catalog
    return _kev["ids"], _kev["released"]

async def epss(client, cves):
    """Returns ({cve: record}, ok)."""
    scores, ok = {}, True
    for i in range(0, len(cves), 80):
        try:
            data = await _request(client, "GET", EPSS_URL,
                                  params={"cve": ",".join(cves[i:i + 80])})
            for row in data["data"]:
                scores[row["cve"]] = {"epss": float(row["epss"]),
                                      "percentile": float(row["percentile"]),
                                      "date": row.get("date")}
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            ok = False
    return scores, ok

import asyncio, json, pathlib
import httpx, pytest
from app import intel
from app.priority import prioritise, severity
from app.lockfile import LockfileError, parse
from app.osv import fixed_version
from app.paths import find_paths
from app.scanner import scan

DEMO = json.loads((pathlib.Path(__file__).parents[2] / "demo/package-lock.json").read_text())
FAKE = {"id": "TEST-1", "aliases": ["CVE-0000-1"], "database_specific": {"severity": "HIGH"}, "affected": [{"package": {"ecosystem": "npm", "name": "qs"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "6.11.0"}, {"fixed": "6.11.9"}]}]}]}

def run(handler, lock=DEMO):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await scan(lock, c)
    return asyncio.run(go())

REGISTRY = {"express": {"versions": {"4.18.2": {"dependencies": {"qs": "6.11.0"}}, "4.19.0": {"dependencies": {"qs": "6.11.9"}}}},
            "body-parser": {"versions": {"1.20.1": {"dependencies": {"qs": "6.11.0"}}, "1.20.2": {"dependencies": {"qs": "6.11.9"}}}}}

def mock(req):
    if req.url.host == "registry.npmjs.org":
        return httpx.Response(200, json=REGISTRY[req.url.path.lstrip("/")])
    if req.url.host == "api.first.org":
        return httpx.Response(200, json={"data": [{"cve": "CVE-0000-1", "epss": "0.5", "percentile": "0.9"}]})
    if req.url.host == "www.cisa.gov":
        return httpx.Response(200, json={"vulnerabilities": []})
    if req.method == "GET":
        return httpx.Response(200, json=FAKE)
    qs = json.loads(req.content)["queries"]
    return httpx.Response(200, json={"results": [
        {"vulns": [{"id": "TEST-1"}]} if q["package"]["name"] == "qs" else {} for q in qs]})

def test_multiple_paths():
    f = run(mock)["findings"][0]
    assert len(f["paths"]) == 3 and f["direct"] and f["fixed_version"] == "6.11.9"

def test_failure_is_not_clean():
    r = run(lambda req: httpx.Response(400))
    assert r["status"] == "FAILED" and len(r["unchecked"]) == 3

def test_nested_version_and_cycle():
    g, _, _ = parse({"lockfileVersion": 2, "packages": {
        "": {"dependencies": {"a": "1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "2"}},
        "node_modules/a/node_modules/b": {"version": "2.0.0", "dependencies": {"a": "1"}},
        "node_modules/b": {"version": "1.0.0"}}})
    assert g.has_edge("a@1.0.0", "b@2.0.0") and not g.has_edge("a@1.0.0", "b@1.0.0")
    assert len(find_paths(g, "b@2.0.0")[0]) == 1

def test_bad_lockfile():
    with pytest.raises(LockfileError):
        parse({"lockfileVersion": 1})

def test_fix_outside_range():
    assert fixed_version(FAKE, "qs", "6.12.0") is None

@pytest.fixture(autouse=True)
def clear_kev():
    intel._kev.update(ids=None, at=0)

def test_p1_from_epss():
    r = run(mock)
    assert r["status"] == "COMPLETE" and r["findings"][0]["priority"] == "P1"

@pytest.mark.parametrize("host", ["api.first.org", "www.cisa.gov"])
def test_intel_down_is_partial(host):
    r = run(lambda q: httpx.Response(404) if q.url.host == host else mock(q))
    f = r["findings"][0]
    assert r["status"] == "PARTIAL"
    assert f["epss" if host == "api.first.org" else "kev"] is None

def test_priority_rules():
    base = {"kev": False, "severity": "MEDIUM", "epss": None}
    assert prioritise(base)[0] == "P3"
    assert prioritise({**base, "kev": True})[0] == "P0"
    assert prioritise({**base, "severity": "UNKNOWN"})[0] == "UNKNOWN"

def test_cvss_vector():
    v = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    assert severity(v) == (9.8, "CRITICAL")

import asyncio, copy, json
import httpx, pytest
from app import intel
from app.osv import semver
from app.remediation import satisfies
from app.simulate import compare, simulate
from test_scan import DEMO, FAKE, mock, run

@pytest.fixture(autouse=True)
def clear_kev():
    intel._kev.update(ids=None, at=0)

@pytest.mark.parametrize("v,r,ok", [
    ("6.11.9", "^6.11.0", True), ("7.0.0", "^6.11.0", False), ("6.11.9", "6.11.0", False),
    ("0.2.5", "^0.2.3", True), ("0.3.0", "^0.2.3", False), ("1.2.9", "~1.2.3", True), ("1.3.0", "~1.2.3", False),
    ("2.0.0", ">=1 <3", True), ("3.0.0", "1.x || 3.x", True), ("1.5.0", "1.2.3 - 1.9.0", True),
    ("1.0.0", "*", True), ("2.0.0-beta.1", "^2.0.0", False), ("1.0.0", "latest", False)])
def test_satisfies(v, r, ok):
    assert satisfies(v, r) is ok

def test_remediation_options():
    opts = {(o["action"], o.get("parent")): o for o in run(mock)["findings"][0]["remediation"]}
    assert opts[("UPGRADE_DIRECT", None)]["package_json_range_admits_fix"] is True
    express = opts[("UPGRADE_PARENT", "express")]
    assert express["to"] == "4.19.0" and not express["major_change"]
    assert opts[("UPGRADE_PARENT", "body-parser")]["to"] == "1.20.2"

def test_registry_down_is_partial():
    r = run(lambda q: httpx.Response(503) if q.url.host == "registry.npmjs.org" else mock(q))
    assert r["status"] == "PARTIAL" and any(o.get("reason") for o in r["findings"][0]["remediation"])

def versioned(req):  # qs is vulnerable below 6.11.9
    if req.method == "POST" and "osv" in req.url.host:
        qs = json.loads(req.content)["queries"]
        return httpx.Response(200, json={"results": [
            {"vulns": [{"id": "TEST-1"}]} if q["package"]["name"] == "qs" and semver(q["version"]) < semver("6.11.9") else {}
            for q in qs]})
    return mock(req)

def sim(lock, version):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(versioned)) as c:
            return await simulate(lock, [{"name": "qs", "version": version}], c)
    return asyncio.run(go())

DIRECT = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"qs": "^6.11.0"}},
          "node_modules/qs": {"version": "6.11.0"}}}

def test_simulation_fix_removes_finding():
    r = sim(DIRECT, "6.11.9")
    assert r["status"] == "FIX EXPECTED TO REMOVE FINDING" and "MODEL_SIMULATION" in r["note"]
    assert r["comparison"]["packages"]["UPGRADED"] == ["qs"]
    assert r["comparison"]["before"]["vulnerable_paths"] == 1 and r["comparison"]["after"]["vulnerable_paths"] == 0

def test_simulation_still_present_and_conflict():
    assert sim(DIRECT, "6.11.1")["status"] == "VULNERABILITY STILL PRESENT"
    r = sim(DEMO, "6.11.9")  # express and body-parser pin qs 6.11.0 exactly
    assert r["status"] == "VERSION CONSTRAINT CONFLICT" and {c["required_by"] for c in r["conflicts"]} == {"express@4.18.2", "body-parser@1.20.1"}

def test_compare_real_lockfiles():
    after = copy.deepcopy(DIRECT); after["packages"]["node_modules/qs"]["version"] = "6.11.9"
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(versioned)) as c:
            return await compare(DIRECT, after, c)
    assert asyncio.run(go())["vulnerabilities"]["removed"] == [("qs", "6.11.0", "TEST-1")]

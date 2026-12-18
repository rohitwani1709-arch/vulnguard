import copy, hashlib
import httpx, pytest
from fastapi.testclient import TestClient
from app import db, intel, main
from test_step5 import DIRECT, versioned

KEY = hashlib.sha256(b"workspace-1").hexdigest()

@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNGUARD_DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(main, "http_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(versioned)))
    intel._kev.update(ids=None, at=0)
    return TestClient(main.app)

def post(api, lock, **extra):
    return api.post("/api/scans", json={**lock, "project_name": "demo", "project_key": KEY, **extra})

def fixed(lock):
    out = copy.deepcopy(lock); out["packages"]["node_modules/qs"]["version"] = "6.11.9"
    return out

def test_history_and_saved_compare(api):
    first = post(api, DIRECT).json()
    second = post(api, fixed(DIRECT)).json()
    hist = api.get(f"/api/projects/{KEY}/scans").json()
    assert [h["id"] for h in hist] == [second["scan_id"], first["scan_id"]]
    assert hist[1]["vulnerability_count"] == 1 and hist[0]["vulnerability_count"] == 0
    d = api.post("/api/scans/compare", json={"previous_scan_id": first["scan_id"], "current_scan_id": second["scan_id"]}).json()
    assert d["advisories"]["fixed"] == [["qs", "TEST-1"]] and d["packages"]["UPGRADED"] == ["qs"]
    assert api.get(f"/api/scans/{first['scan_id']}").json()["findings"][0]["id"] == "TEST-1"

def test_scan_without_project_is_not_stored(api):
    assert "scan_id" not in api.post("/api/scans", json=DIRECT).json()

def test_validation_and_errors(api):
    assert post(api, DIRECT, project_key="../../etc/passwd").status_code == 422
    assert api.get("/api/scans/999").status_code == 404
    assert api.get("/api/projects/not-a-key/scans").status_code == 422
    assert api.post("/api/scans", json={"lockfileVersion": 1, "packages": {}}).status_code == 422
    bad = {"lockfile": DIRECT, "changes": [{"name": "qs; rm -rf", "version": "1.0.0"}]}
    assert api.post("/api/simulate-fix", json=bad).status_code == 422

def test_compare_rejects_other_project(api):
    a = post(api, DIRECT).json()["scan_id"]
    b = api.post("/api/scans", json={**DIRECT, "project_name": "other", "project_key": "a" * 64}).json()["scan_id"]
    assert api.post("/api/scans/compare", json={"previous_scan_id": a, "current_scan_id": b}).status_code == 422

def test_retention_and_migration(api, monkeypatch):
    monkeypatch.setattr(db, "KEEP", 2)
    for _ in range(4):
        post(api, DIRECT)
    assert len(api.get(f"/api/projects/{KEY}/scans").json()) == 2
    with db.connect() as con:
        assert con.execute("PRAGMA user_version").fetchone()[0] == 1

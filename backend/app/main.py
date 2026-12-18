import json
from datetime import datetime, timezone
from typing import Literal
import httpx
from fastapi import FastAPI, HTTPException, Path, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from . import db, report
from .lockfile import LockfileError
from .scanner import scan
from .simulate import compare, diff, simulate

app = FastAPI(title="VulnGuard AI")
KEY = r"^[0-9a-f]{64}$"
MAX_BODY = 30 * 1024 * 1024

@app.middleware("http")
async def limit_body(request: Request, call_next):
    length = request.headers.get("content-length", "0")
    if length.isdigit() and int(length) > MAX_BODY:
        return JSONResponse({"detail": "Request too large"}, status_code=413)
    return await call_next(request)

def http_client():
    return httpx.AsyncClient(timeout=20)

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class ScanRequest(BaseModel):
    lockfileVersion: int
    packages: dict[str, dict]
    project_name: str | None = Field(default=None, max_length=100)
    project_key: str | None = Field(default=None, pattern=KEY)  # hash of the workspace id, never a path

    def lock(self):
        return {"lockfileVersion": self.lockfileVersion, "packages": self.packages}

class Change(BaseModel):
    name: str = Field(pattern=r"^(@[a-z0-9~._-]+/)?[a-z0-9~._-]+$", max_length=214)
    version: str = Field(pattern=r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")

class SimulateRequest(BaseModel):
    lockfile: ScanRequest
    changes: list[Change] = Field(min_length=1, max_length=20)

class CompareRequest(BaseModel):
    before: ScanRequest
    after: ScanRequest

class SavedCompareRequest(BaseModel):
    previous_scan_id: int
    current_scan_id: int

async def _run(fn):
    try:
        async with http_client() as client:
            return await fn(client)
    except LockfileError as e:
        raise HTTPException(422, str(e))

@app.get("/api/health")
def health():
    return {"status": "ok"}

@app.post("/api/scans")
async def create_scan(req: ScanRequest):
    started = now()
    result = await _run(lambda c: scan(req.lock(), c))
    if req.project_key:  # stored only when the client identifies a project
        result["scan_id"] = db.save_scan(req.project_name or "project", req.project_key, started, now(),
                                         req.packages, result)
    return result

@app.post("/api/scans/compare")
def compare_saved(req: SavedCompareRequest):
    a, b = db.get_scan(req.previous_scan_id), db.get_scan(req.current_scan_id)
    if not a or not b:
        raise HTTPException(404, "Scan not found")
    if a["project_id"] != b["project_id"]:
        raise HTTPException(422, "Scans belong to different projects")
    d = diff(a["result"], b["result"])
    db.save_comparison(req.previous_scan_id, req.current_scan_id, d["advisories"])
    return d

@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Scan not found")
    return s["result"]

@app.get("/api/scans/{scan_id}/report")
def scan_report(scan_id: int, format: Literal["json", "html"] = "html"):
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(404, "Scan not found")
    rep = report.build(s["project_name"], s["started_at"], s["result"])
    if format == "json":
        return Response(json.dumps(rep, indent=2), media_type="application/json")
    return Response(report.render_html(rep), media_type="text/html")

@app.get("/api/projects/{key}/scans")
def project_history(key: str = Path(pattern=KEY)):
    return db.history(key)

@app.post("/api/simulate-fix")
async def simulate_fix(req: SimulateRequest):
    return await _run(lambda c: simulate(req.lockfile.lock(), [x.model_dump() for x in req.changes], c))

@app.post("/api/compare")
async def compare_lockfiles(req: CompareRequest):
    return await _run(lambda c: compare(req.before.lock(), req.after.lock(), c))

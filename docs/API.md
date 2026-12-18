# API (interactive docs at `/docs`)
| Method and path | Purpose |
|---|---|
| GET `/api/health` | Liveness |
| POST `/api/scans` | Scan `{lockfileVersion, packages, project_name?, project_key?}`; stored when `project_key` (sha256 hex) is given |
| GET `/api/scans/{id}` | Stored scan result |
| GET `/api/scans/{id}/report?format=html\|json` | Security report |
| GET `/api/projects/{key}/scans` | Scan history, newest first |
| POST `/api/scans/compare` | `{previous_scan_id, current_scan_id}` advisory and package diff |
| POST `/api/compare` | Scan and diff two lockfiles (verify a real proposed lockfile) |
| POST `/api/simulate-fix` | `{lockfile, changes:[{name, version}]}` model-based simulation |
Errors: 404 unknown scan, 413 body over 30 MB, 422 invalid input. Statuses: COMPLETE, PARTIAL, FAILED. Packages that could not be checked are listed in `unchecked` and never reported as safe.

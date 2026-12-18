# Architecture
```
VS Code extension --(package names, versions, dependency ranges)--> FastAPI backend --> OSV, EPSS, CISA KEV, npm registry
   | tree views, watcher, graph webview                               | parse > graph > match > enrich > prioritise > remediate
   '-- React Flow graph (webview)                                     '-- SQLite (scans, history, comparisons)
```
- `lockfile.py` parses v2/v3 `packages`, resolving each dependency like npm (nearest `node_modules` walking up). Git, link, local and unversioned entries are SKIPPED with a reason.
- `paths.py` enumerates simple root-to-package paths in the ancestor subgraph only, capped at 50 and flagged when truncated.
- `osv.py` batch-queries exact name and version, pages results, retries 429/5xx with backoff, fetches details, and picks the fixed version of the affected range containing the installed version.
- `intel.py` looks up EPSS per CVE and caches the KEV catalog for 6 hours. Missing data stays `null` (unknown) and makes the scan PARTIAL.
- `priority.py`: P0 KEV or OSV malicious record; P1 high/critical with EPSS at or above the threshold; P2 other high/critical; P3 medium; P4 low; UNKNOWN without severity.
- `remediation.py` and `simulate.py` build options from lockfile ranges and registry metadata, then simulate by version swap and rescan. `db.py` stores results with versioned migrations. `report.py` renders reports.
- Extension: `core.ts` (pure logic), `extension.ts` (detection, debounce, cancellation, stale-result protection), `findingsView.ts`, `historyView.ts`, `graphPanel.ts`.

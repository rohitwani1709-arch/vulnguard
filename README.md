# VulnGuard AI

IDE-integrated npm dependency security analysis: finds vulnerable direct and transitive dependencies, shows every dependency path to
them, prioritises with EPSS and CISA KEV, suggests fixes, simulates them, tracks history and writes reports.

**Components:** `backend/` (FastAPI, NetworkX, SQLite) · `graph-ui/` (React, Vite, Tailwind, React Flow) · `vscode-extension/` (TypeScript).
**Docs:** `docs/INSTALLATION.md`, `ARCHITECTURE.md`, `API.md`, `SECURITY.md`, `DEMO.md`.

## Implemented
- npm `package-lock.json` v2/v3 parsing with npm's nested resolution, no install, no scripts
- Dependency graph, all bounded paths to each vulnerable package, cycle safe
- OSV matching by exact version with retries; failures are reported as unchecked, never clean
- EPSS and CISA KEV enrichment; transparent, configurable P0 to P4 rules with a reason per finding
- Remediation options (direct upgrade, lockfile update, parent upgrade from the npm registry) with evidence
- Model-based fix simulation and before/after comparison of scans or real lockfiles
- VS Code: auto-detect, scan on open, debounced file watcher, findings and history views, interactive graph, report command
- SQLite history with migrations and retention; HTML and JSON reports

## Limitations
- npm lockfile v2/v3 only; no PyPI, Maven, Go or Cargo
- Simulation swaps versions inside the existing tree; it cannot resolve a new transitive tree. Verify parent upgrades with a real lockfile
- No reachability analysis: findings say a vulnerable version is present, not that the vulnerable code is used
- Findings and remediation are stored per scan as JSON, not normalised tables; SQLite only (no PostgreSQL yet)
- No authentication: run the backend on localhost only. No PDF export (print the HTML report)
- The graph has no branch collapsing or proposed-fix styling; compare results appear in the Output panel
- Docker files are provided but untested

## How it relates to existing tools
`npm audit`, Dependabot, osv-scanner and Dependency-Track already match advisories and many suggest fixes. VulnGuard's differences are the
in-editor workflow, per-finding path analysis, KEV and EPSS driven priority with explicit reasons, and fix simulation. Whether this improves
prioritisation over CVSS-only ranking is a research question this project has not measured; check each tool's current features before citing them.

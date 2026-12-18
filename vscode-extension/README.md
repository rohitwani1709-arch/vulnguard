# VulnGuard AI

Scans the `package-lock.json` (v2/v3) of the open workspace, matches exact versions against OSV, enriches with EPSS and CISA KEV,
and shows vulnerable dependency paths, remediation options and scan history inside VS Code.

Requires the VulnGuard backend (default `http://127.0.0.1:8000`, setting `vulnguard.apiUrl`).
Only package names, versions and dependency relationships are sent. Source code, `.env` files, registry URLs and integrity hashes stay local.
Nothing is ever installed, and your dependency files are never modified.

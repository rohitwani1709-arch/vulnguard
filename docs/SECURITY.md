# Security and privacy
- Sent to the backend: package names, versions, dependency ranges, a hash of the workspace id and the folder name. Not sent: source code, `.env`, registry URLs, integrity hashes, scripts.
- Scanning never runs `npm install`, lifecycle scripts or any package code; dependency files are never modified.
- The backend sends only names and versions to OSV, EPSS, KEV and the npm registry, over HTTPS with timeouts.
- Input validation: lockfile version and shape, package name and version patterns, hex project key, 30 MB request limit (extension limit 20 MB).
- Report HTML escapes all scan text and has a restrictive CSP and no scripts. The graph webview uses a nonce CSP and local resources only.
- `vulnguard.apiUrl` is machine scoped so a workspace cannot redirect scans. The backend binds to localhost and has no authentication or CORS; do not expose it publicly as is.
- Errors shown to users carry no stack traces. Retention: 50 scans per project.
- Known gaps: no auth, the request limit relies on the Content-Length header, the database is not encrypted.

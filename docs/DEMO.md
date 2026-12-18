# Demo (`demo/` project: hand-written lockfile with real package versions; results come from live OSV, EPSS and KEV)
1. Start the backend, open `demo` in the Extension Development Host (or with the installed VSIX).
2. The status bar shows SCANNING then COMPLETE; the shield view lists findings with priority and reason.
3. Expand a `qs` finding: three paths (direct, via express, via express and body-parser), CVSS, EPSS, KEV, fixed version, remediation options.
4. Open the graph: the finding's paths are highlighted; switch filters and views.
5. Click a remediation option to simulate. Expect a constraint conflict: express and body-parser pin `qs` exactly.
6. Edit `package-lock.json` (for example set `qs` to a fixed version) and save: a rescan starts after about 3 seconds.
7. Scan History: click an older scan to compare with the latest. Run **Generate Security Report** for HTML or JSON.

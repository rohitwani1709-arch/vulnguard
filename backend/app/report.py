"""Security report (JSON and HTML). All scan data is untrusted text and is HTML-escaped."""
import html
from collections import Counter
from datetime import datetime, timezone

DISCLAIMER = ("This report lists known vulnerabilities matched at scan time. It is not proof that the application "
              "is secure: a package with no known match is not guaranteed safe.")
ORDER = ["P0", "P1", "P2", "UNKNOWN", "P3", "P4"]

def _limitations(r):
    out = ["Detection covers published advisories only (OSV). Reachability of vulnerable code is not analysed.",
           "Upgrade compatibility is checked against semver ranges only; run your test suite before applying changes."]
    if r["status"] != "COMPLETE":
        out.append(f"Scan status is {r['status']}: results are incomplete.")
    if r["unchecked"]:
        out.append(f"{len(r['unchecked'])} package(s) could not be checked and are NOT confirmed safe: " + ", ".join(r["unchecked"][:20]))
    if r["skipped"]:
        out.append(f"{len(r['skipped'])} lockfile entr(ies) were skipped (workspace, link, git or local sources).")
    out += r["warnings"]
    if any(f["epss"] is None for f in r["findings"]):
        out.append("EPSS is unknown for some findings (no CVE mapping or lookup failed).")
    if any(f["kev"] is None for f in r["findings"]):
        out.append("CISA KEV status is unknown for some findings; a KEV match would raise them to P0.")
    return out

def build(project_name, started_at, result):
    findings = result["findings"]
    dist = Counter(f["priority"] for f in findings)
    no_fix = [f for f in findings if all(o["action"] == "MANUAL" for o in f.get("remediation", []))]
    return {
        "report_version": 1, "disclaimer": DISCLAIMER,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": {"name": project_name},
        "scan": {"id": result.get("scan_id"), "started_at": started_at, "status": result["status"],
                 "package_count": result["package_count"]},
        "summary": {"findings": len(findings), "vulnerable_packages": len({(f["package"], f["version"]) for f in findings}),
                    "direct": sum(f["direct"] for f in findings), "transitive": sum(not f["direct"] for f in findings),
                    "priority_distribution": {p: dist.get(p, 0) for p in ORDER}},
        "findings": findings,
        "remaining_risks": [f"{f['package']}@{f['version']} {f['id']}: no verified fix option" for f in no_fix]
                           + ([f"{len(result['unchecked'])} package(s) unchecked"] if result["unchecked"] else []),
        "data_sources": {"osv": "queried live during the scan", "cisa_kev_catalog_released": result.get("kev_released"),
                         "epss_scores_dated": sorted({f["epss_date"] for f in findings if f.get("epss_date")})},
        "limitations": _limitations(result),
    }

_CSS = """:root{--bg:#fff;--fg:#1b1f23;--mut:#57606a;--line:#d0d7de;--card:#f6f8fa}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#9da7b3;--line:#30363d;--card:#161b22}}
body{margin:0 auto;max-width:960px;padding:24px;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
h1,h2,h3{line-height:1.25}.mut{color:var(--mut)}table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top}th{width:30%;background:var(--card)}
.f{border:1px solid var(--line);border-radius:6px;padding:4px 16px 12px;margin:16px 0}code{word-break:break-all}"""

def render_html(rep):
    e = lambda x: html.escape("unknown" if x is None else str(x))
    kev = lambda v: "unknown" if v is None else "listed" if v else "not listed"
    s, sc = rep["summary"], rep["scan"]
    out = [f"<!doctype html><html lang=en><head><meta charset=utf-8>",
           "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           f"<title>VulnGuard report: {e(rep['project']['name'])}</title><style>{_CSS}</style></head><body>",
           f"<h1>VulnGuard security report</h1><p class=mut>{e(rep['disclaimer'])}</p>",
           "<h2>1. Project and scan</h2><table>",
           f"<tr><th>Project</th><td>{e(rep['project']['name'])}</td></tr><tr><th>Scan started</th><td>{e(sc['started_at'])}</td></tr>",
           f"<tr><th>Status</th><td>{e(sc['status'])}</td></tr><tr><th>Packages in inventory</th><td>{e(sc['package_count'])}</td></tr>",
           f"<tr><th>Report generated</th><td>{e(rep['generated_at'])}</td></tr></table>",
           "<h2>2. Summary</h2><table>",
           f"<tr><th>Findings</th><td>{s['findings']} ({s['direct']} direct, {s['transitive']} transitive)</td></tr>",
           f"<tr><th>Vulnerable packages</th><td>{s['vulnerable_packages']}</td></tr>",
           "<tr><th>Priority distribution</th><td>" + ", ".join(f"{p}: {n}" for p, n in s["priority_distribution"].items()) + "</td></tr></table>",
           "<h2>3. Findings</h2>"]
    for f in rep["findings"]:
        paths = "".join(f"<li>Project → {e(' → '.join(p))}</li>" for p in f["paths"][:5])
        more = f"<li class=mut>Showing 5 of {f['path_count']}{'+' if f['paths_truncated'] else ''} paths</li>" if f["path_count"] > 5 else ""
        fixes = "".join("<li>" + (e("Manual investigation: " + o["reason"]) if o["action"] == "MANUAL" else
                        e(f"{o['action'].replace('_', ' ').title()} to {o['to']}" + (" (major version change)" if o.get("major_change") else "")
                          + f". Evidence: {o['evidence']}")) + "</li>" for o in f.get("remediation", []))
        out.append(f"<section class=f><h3>{e(f['priority'])} · {e(f['package'])}@{e(f['version'])} <small class=mut>{e(f['id'])}</small></h3>"
                   f"<p>{e(f['summary'])}</p><table>"
                   f"<tr><th>Severity / CVSS</th><td>{e(f['severity'])} / {e(f['cvss'])}</td></tr>"
                   f"<tr><th>EPSS</th><td>{e(f['epss'])} (percentile {e(f.get('epss_percentile'))}, scored {e(f.get('epss_date'))})</td></tr>"
                   f"<tr><th>CISA KEV</th><td>{kev(f['kev'])}</td></tr>"
                   f"<tr><th>Dependency</th><td>{'direct' if f['direct'] else 'transitive'}, {e(f['scope'])}, depth {e(f['depth'])}</td></tr>"
                   f"<tr><th>Vulnerable paths</th><td>{e(f['path_count'])}</td></tr><tr><th>Fixed version</th><td>{e(f['fixed_version'])}</td></tr>"
                   f"<tr><th>Why this priority</th><td>{e(f['priority_reason'])}</td></tr></table>"
                   f"<h4>Dependency paths</h4><ul>{paths}{more}</ul><h4>Recommended remediation</h4><ul>{fixes}</ul></section>")
    if not rep["findings"]:
        out.append("<p>No known vulnerabilities were matched. See limitations below.</p>")
    li = lambda items: "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>" if items else "<p>None identified.</p>"
    d = rep["data_sources"]
    out += ["<h2>4. Remaining risks</h2>", li(rep["remaining_risks"]),
            f"<h2>5. Data sources</h2><ul><li>OSV: {e(d['osv'])}</li><li>CISA KEV catalog released: {e(d['cisa_kev_catalog_released'])}</li>"
            f"<li>EPSS score dates: {e(', '.join(d['epss_scores_dated']) or 'none')}</li></ul>",
            "<h2>6. Scan limitations</h2>", li(rep["limitations"]), "</body></html>"]
    return "".join(out)

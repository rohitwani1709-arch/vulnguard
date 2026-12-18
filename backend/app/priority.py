"""Transparent, configurable rules. Not an industry-standard score."""
import os
from cvss import CVSS3, CVSS4

EPSS_HIGH = float(os.getenv("VULNGUARD_EPSS_HIGH", "0.1"))
ORDER = ["P0", "P1", "P2", "UNKNOWN", "P3", "P4"]

def severity(vuln):
    """Returns (cvss score or None, label). CVSS v3 is preferred over v4."""
    vectors = {s.get("type"): s.get("score") for s in (vuln or {}).get("severity", [])}
    for kind, parser in (("CVSS_V3", CVSS3), ("CVSS_V4", CVSS4)):
        try:
            score = float(parser(vectors[kind]).base_score)
        except Exception:  # missing or malformed vector
            continue
        label = ("CRITICAL" if score >= 9 else "HIGH" if score >= 7
                 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "UNKNOWN")
        return score, label
    label = str((vuln or {}).get("database_specific", {}).get("severity", "UNKNOWN")).upper()
    return None, "MEDIUM" if label == "MODERATE" else label

def prioritise(f):
    if f["kev"]:
        return "P0", "Listed in CISA KEV (known exploited)"
    label, score = f["severity"], f["epss"]
    if label in ("CRITICAL", "HIGH"):
        if score is not None and score >= EPSS_HIGH:
            p, why = "P1", f"{label} severity and EPSS {score:.3f} >= {EPSS_HIGH}"
        else:
            why = f"EPSS {score:.3f} below {EPSS_HIGH}" if score is not None else "EPSS unknown"
            p, why = "P2", f"{label} severity; {why}"
    elif label in ("MEDIUM", "LOW"):
        p, why = ("P3" if label == "MEDIUM" else "P4"), f"{label} severity"
    else:
        p, why = "UNKNOWN", "No severity data; review manually"
    if f["kev"] is None:
        why += "; KEV status unknown"
    return p, why

def sort_key(f):
    return (ORDER.index(f["priority"]), -(f["epss"] or 0), -(f["cvss"] or 0),
            f["scope"] != "production", not f["direct"], f["fixed_version"] is None)

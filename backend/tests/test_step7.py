import json
import pytest
from app import report
from test_scan import DEMO, mock, run
from test_step6 import KEY, api, post  # noqa: F401  (api is a fixture)
from test_step5 import DIRECT

def test_json_report_sections():
    rep = report.build("demo", "2026-12-18T10:00:00+00:00", {**run(mock), "scan_id": 7})
    assert rep["scan"]["id"] == 7 and rep["summary"]["findings"] == 1
    assert rep["summary"]["priority_distribution"]["P1"] == 1
    assert rep["data_sources"]["epss_scores_dated"] == [] and "not proof" in rep["disclaimer"]
    assert rep["findings"][0]["remediation"] and not rep["remaining_risks"]

def test_limitations_for_partial_scan():
    result = run(mock)
    result.update(status="PARTIAL", unchecked=["a@1.0.0"], skipped=[{"entry": "x", "reason": "git"}])
    result["findings"][0]["kev"] = None
    text = " ".join(report.build("demo", "t", result)["limitations"])
    assert "NOT confirmed safe" in text and "skipped" in text and "KEV status is unknown" in text

def test_html_escapes_untrusted_text():
    result = run(mock)
    result["findings"][0]["summary"] = "<script>alert(1)</script>"
    page = report.render_html(report.build("<b>x</b>", "t", result))
    assert "<script>" not in page and "&lt;script&gt;" in page and "&lt;b&gt;x" in page
    assert "Content-Security-Policy" in page and "6. Scan limitations" in page

def test_report_endpoints(api):
    sid = post(api, DIRECT).json()["scan_id"]
    page = api.get(f"/api/scans/{sid}/report")
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    assert "qs@6.11.0" in page.text and "not proof" in page.text
    data = json.loads(api.get(f"/api/scans/{sid}/report?format=json").text)
    assert data["project"]["name"] == "demo" and data["scan"]["id"] == sid
    assert api.get(f"/api/scans/{sid}/report?format=pdf").status_code == 422
    assert api.get("/api/scans/999/report").status_code == 404

def test_oversized_request_rejected(api):
    r = api.post("/api/scans", content=b"{}", headers={"content-length": str(31 * 1024 * 1024),
                                                      "content-type": "application/json"})
    assert r.status_code == 413

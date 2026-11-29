# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Executive overview and compliance reports, built from the same data as the dashboards."""
import html
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402

c = TestClient(main.app)
H = {"X-API-Key": "nm_demo_9f2c41e7b8"}


def test_executive_report_per_audience():
    s = c.get("/api/summary", headers=H).json()
    for audience, heading in (("leadership", "Leadership summary"), ("security", "Security engineering"), ("devops", "DevOps")):
        r = c.get("/api/v1/reports/executive", headers=H, params={"audience": audience})
        assert r.status_code == 200 and heading in r.text
        assert "default-src 'none'" in r.headers["content-security-policy"]
    full = c.get("/api/v1/reports/executive", headers=H).text
    assert all(h in full for h in ("Leadership summary", "Security engineering", "DevOps"))
    assert f"{s['kpis']['posture_score']}<small>/100</small>" in full     # the same figure as the dashboard
    csv = c.get("/api/v1/reports/executive", headers=H, params={"format": "csv"}).text
    assert f'"leadership","open_findings","{s["kpis"]["open_findings"]}"' in csv
    assert c.get("/api/v1/reports/executive", headers=H, params={"audience": "board"}).status_code == 422


def test_compliance_report_with_evidence():
    rows = c.get("/api/compliance", headers=H).json()
    r = c.get("/api/v1/reports/compliance", headers=H)
    assert r.status_code == 200 and "Summary by framework" in r.text
    assert all(html.escape(x["control"]) in r.text for x in rows)
    fw = rows[0]["framework"]
    one = c.get("/api/v1/reports/compliance", headers=H, params={"framework": fw, "format": "csv"}).text.splitlines()
    assert one[0].startswith('"framework","control"') and all(line.startswith(f'"{fw}"') for line in one[1:])
    assert len(one) - 1 == sum(1 for x in rows if x["framework"] == fw)


def test_rename_organisation():
    before = c.get("/api/tenant", headers=H).json()["name"]
    try:
        r = c.put("/api/v1/organisation", headers=H, json={"name": "  Orion   Financial  Group Ltd "})
        assert r.status_code == 200 and r.json()["name"] == "Orion Financial Group Ltd"
        assert c.get("/api/tenant", headers=H).json()["name"] == "Orion Financial Group Ltd"
        assert "Orion Financial Group Ltd" in c.get("/api/v1/reports/executive", headers=H, params={"audience": "devops"}).text
        assert c.put("/api/v1/organisation", headers=H, json={"name": "<script>"}).status_code == 422
        assert c.put("/api/v1/organisation", headers=H, json={"name": "x"}).status_code == 422
        assert any(e.get("event") == "tenant.renamed" for e in c.get("/api/audit", headers=H).json())
    finally:
        c.put("/api/v1/organisation", headers=H, json={"name": before})

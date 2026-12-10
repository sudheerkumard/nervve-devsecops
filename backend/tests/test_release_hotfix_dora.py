# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Hotfix route (every check runs, only approvals are shortened), CAB approval mode, deployment outcomes, DORA metrics,
Sonar quality gate, and Sonar / Burp Suite imports."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest  # noqa: E402

from app import releases as R  # noqa: E402
from tests.test_releases import SHA, P, Store, _quality, gate_ok  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "engine"))
from myelin_engine import importers  # noqa: E402


def _stages(s, **prod):
    st = [dict(x) for x in R.DEFAULT_STAGES]
    st[1] = {**st[1], **prod}
    R.save_stages(s, st, "admin")


def _to_qa(s, sha=SHA):
    dev, lead = P("dev", "developer"), P("lead", "security_lead")
    R.record_quality(s, {"repo": "shop", "commit": sha, "tests": {"total": 50, "failed": 0}, "coverage": 90}, "ci")
    q = R.request(s, {"repo": "shop", "commit": sha, "stage": "qa"}, dev.actor, security_gate=gate_ok)
    R.review(s, q["id"], "approved", "ok for QA", lead, security_gate=gate_ok, mfa_ok=True)
    assert R.gate(s, "shop", sha, "qa", "ci", security_gate=gate_ok)["decision"] == "allow"


def _prod_evidence(s, sha=SHA):
    s._pipelines.append({"repo": "shop-qa", "engines": ["dast"], "started": datetime.now(timezone.utc).isoformat()})
    R.record_pentest(s, {"repo": "shop", "tester": "Red Team", "result": "pass", "open": {}}, "lead")


def test_hotfix_keeps_every_check_and_shortens_approvals():
    s = Store()
    _stages(s, hotfix={"enabled": True, "approvals": {"count": 1, "roles": ["security_lead"], "mfa": True}})
    _quality(s)
    dev, lead = P("dev", "developer"), P("lead", "security_lead")
    with pytest.raises(R.ReleaseError, match="reason"):
        R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "hotfix": True}, dev.actor, security_gate=gate_ok)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "hotfix": True, "hotfix_reason": "INC0012345"},
                  dev.actor, security_gate=gate_ok)
    # no check is skipped: QA first, DAST and pen test still required
    assert p["hotfix"] and p["status"] == "blocked" and {"after.qa", "dast.run", "pentest"} <= {c["id"] for c in p["checks"]}
    _to_qa(s)
    _prod_evidence(s)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "dast_target": "shop-qa"}, dev.actor, security_gate=gate_ok)
    assert p["hotfix"] and p["status"] == "awaiting_approval" and p["rules"]["approvals"] == 1
    p = R.review(s, p["id"], "approved", "incident fix reviewed", lead, security_gate=gate_ok, mfa_ok=True)
    assert p["status"] == "approved"                                   # one senior approval instead of two


def test_hotfix_needs_the_route_enabled():
    s = Store()
    with pytest.raises(R.ReleaseError, match="not enabled"):
        R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "hotfix": True, "hotfix_reason": "INC1"},
                  "dev@acme.test", security_gate=gate_ok)


def test_cab_mode_waits_for_the_change_decision():
    s = Store()
    _stages(s, approvals={"count": 0, "roles": ["security_lead"], "mfa": True, "mode": "change"})
    _quality(s)
    _to_qa(s)
    _prod_evidence(s)
    dev, lead = P("dev", "developer"), P("lead", "security_lead")
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "dast_target": "shop-qa"}, dev.actor, security_gate=gate_ok)
    assert p["status"] == "awaiting_approval" and "CAB" in next(c for c in p["checks"] if c["id"] == "approvals")["label"]
    with pytest.raises(R.ReleaseError, match="change request"):
        R.review(s, p["id"], "approved", "looks fine", lead, security_gate=gate_ok, mfa_ok=True)
    with pytest.raises(R.ReleaseError, match="cannot approve"):
        R.change_decision(s, p["id"], "approved", dev.actor, "CHG001", "", security_gate=gate_ok)
    p = R.change_decision(s, p["id"], "approved", "cab.chair@acme.test", "CHG001", "approved in CAB", security_gate=gate_ok)
    assert p["status"] == "approved"
    assert R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok)["decision"] == "allow"


def test_both_mode_needs_people_and_cab():
    s = Store()
    _stages(s, approvals={"count": 1, "roles": ["security_lead"], "mfa": True, "mode": "both"})
    _quality(s)
    _to_qa(s)
    _prod_evidence(s)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "dast_target": "shop-qa"}, "dev@acme.test", security_gate=gate_ok)
    p = R.change_decision(s, p["id"], "approved", "cab", "CHG9", "", security_gate=gate_ok)
    assert p["status"] == "awaiting_approval"
    p = R.review(s, p["id"], "approved", "security sign-off", P("lead", "security_lead"), security_gate=gate_ok, mfa_ok=True)
    assert p["status"] == "approved"


def test_cab_rejection_rejects():
    s = Store()
    _stages(s, approvals={"count": 0, "roles": ["security_lead"], "mode": "change"})
    _quality(s)
    _to_qa(s)
    _prod_evidence(s)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "dast_target": "shop-qa"}, "dev@acme.test", security_gate=gate_ok)
    p = R.change_decision(s, p["id"], "rejected", "cab", "CHG2", "window clash", security_gate=gate_ok)
    assert p["status"] == "rejected" and R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok)["decision"] == "block"


def test_deployments_and_dora():
    s = Store()
    now = datetime.now(timezone.utc)
    s._pipelines.append({"repo": "shop", "commit": SHA, "started": (now - timedelta(hours=30)).isoformat()})
    R.record_deployment(s, {"repo": "shop", "commit": SHA, "stage": "production", "outcome": "success",
                            "finished_at": (now - timedelta(hours=6)).isoformat()}, "ci")
    R.record_deployment(s, {"repo": "shop", "commit": "b" * 40, "stage": "production", "outcome": "rolled_back",
                            "finished_at": (now - timedelta(hours=4)).isoformat()}, "ci")
    R.record_deployment(s, {"repo": "shop", "commit": "c" * 40, "stage": "production", "outcome": "success",
                            "finished_at": (now - timedelta(hours=3)).isoformat()}, "ci")
    with pytest.raises(R.ReleaseError, match="outcome"):
        R.record_deployment(s, {"repo": "shop", "commit": SHA, "stage": "production", "outcome": "maybe"}, "ci")
    d = R.dora(s, days=30)
    assert d["deployments"] == 3 and d["successful"] == 2 and d["failed"] == 1
    assert d["change_failure_rate"]["percent"] == 33.3 and d["change_failure_rate"]["band"] == "low"
    assert d["lead_time_hours"]["median"] == 24.0 and d["lead_time_hours"]["band"] == "high"
    assert d["time_to_restore_hours"]["median"] == 1.0 and d["time_to_restore_hours"]["band"] == "high"
    assert d["deployment_frequency"]["per_week"] == round(2 / 30 * 7, 2)


def test_sonar_quality_gate():
    s = Store()
    st = [dict(x) for x in R.DEFAULT_STAGES]
    st[0] = {**st[0], "quality": {**st[0]["quality"], "require_sonar": True}}
    R.save_stages(s, st, "admin")
    R.record_quality(s, {"repo": "shop", "commit": SHA, "tests": {"total": 10, "failed": 0}, "coverage": 90,
                         "sonar": {"projectStatus": {"status": "ERROR", "conditions": [
                             {"status": "ERROR", "metricKey": "new_security_rating", "actualValue": "3", "errorThreshold": "1"}]}}}, "ci")
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "qa"}, "dev@acme.test", security_gate=gate_ok)
    chk = next(c for c in p["checks"] if c["id"] == "quality.sonar")
    assert chk["status"] == "fail" and "new_security_rating" in chk["detail"]
    R.record_quality(s, {"repo": "shop", "commit": SHA, "tests": {"total": 10, "failed": 0}, "coverage": 90,
                         "sonar": {"projectStatus": {"status": "OK", "conditions": []}}}, "ci")
    p = R.refresh(s, R.get(s, p["id"]), "ci", security_gate=gate_ok)
    assert next(c for c in p["checks"] if c["id"] == "quality.sonar")["status"] == "pass"


def test_sonar_and_burp_imports():
    sonar = {"paging": {"total": 2}, "issues": [
        {"key": "A1", "rule": "csharpsquid:S2077", "severity": "CRITICAL", "component": "shop:src/Repo.cs", "line": 42,
         "message": "SQL query built from user input", "type": "VULNERABILITY", "status": "OPEN"},
        {"key": "A2", "rule": "typescript:S1481", "severity": "MINOR", "component": "shop:src/app.ts", "type": "CODE_SMELL", "status": "OPEN"}]}
    fmt, found = importers.parse(json.dumps(sonar), "shop")
    assert fmt == "sonar" and len(found) == 1 and found[0]["file"] == "src/Repo.cs" and found[0]["severity"] == "high"
    burp = ('<?xml version="1.0"?><!DOCTYPE issues [<!ELEMENT issues (issue*)>]><issues burpVersion="2025.1"><issue>'
            '<serialNumber>1</serialNumber><type>1049088</type><name>SQL injection</name><host>https://qa.acme.test</host>'
            '<path>/api/orders</path><severity>High</severity><confidence>Firm</confidence>'
            '<vulnerabilityClassifications><![CDATA[<a>CWE-89: SQL Injection</a>]]></vulnerabilityClassifications></issue></issues>')
    fmt, found = importers.parse(burp.encode(), "shop-qa")
    assert fmt == "burp" and found[0]["engine"] == "dast" and found[0]["cwe"] == "CWE-89" and found[0]["severity"] == "high"
    with pytest.raises(importers.ImportError_, match="entity"):
        importers.parse('<!DOCTYPE x [<!ENTITY a "b">]><issues/>', "x")

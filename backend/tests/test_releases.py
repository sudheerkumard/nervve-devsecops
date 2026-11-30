# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release promotion: per-stage security, quality, DAST, pen-test and approval gates; QA before production; the
stage gate fails closed and records the deployment."""
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import main, releases as R  # noqa: E402
from app.auth.rbac import Principal  # noqa: E402

c = TestClient(main.app)
H = {"X-API-Key": "nm_demo_9f2c41e7b8"}
SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"


class Store:
    """Just what releases.py uses."""
    def __init__(self):
        self.rows, self._findings, self._pipelines = {}, [], []

    def release_records(self, kind):
        return [dict(x) for x in self.rows.get(kind, [])]

    def save_release_record(self, kind, item, actor, event):
        rows = self.rows.setdefault(kind, [])
        rows[:] = [x for x in rows if x["id"] != item["id"]]
        rows.insert(0, dict(item))
        return dict(item)

    def findings(self):
        return self._findings

    def pipelines(self):
        return self._pipelines


def P(name, *roles):
    return Principal(uuid.uuid4(), name, "idp", roles=frozenset(roles), email=f"{name}@acme.test", method="oidc", mfa=True)


def gate_ok(repo, commit, scope, require):
    return {"decision": "pass", "blocking": 0, "warnings": 0, "scanned_at": "2026-11-30T09:00",
            "engines": ["sast", "sca", "secrets", "iac", "cicd", "supply"], "missing_engines": []}


def gate_missing(repo, commit, scope, require):
    return {**gate_ok(repo, commit, scope, require), "missing_engines": ["iac"]}


def _quality(s, total=120, failed=0, coverage=82.5):
    R.record_quality(s, {"repo": "shop", "commit": SHA, "tests": {"total": total, "failed": failed}, "coverage": coverage}, "ci")


def test_qa_then_production_end_to_end():
    s = Store()
    dev, lead, approver, admin = P("dev", "developer"), P("lead", "security_lead"), P("appr", "policy_approver"), P("adm", "tenant_admin")
    # production cannot even start before QA
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, dev.actor, security_gate=gate_ok)
    assert p["status"] == "blocked"
    assert next(x for x in p["checks"] if x["id"] == "after.qa")["status"] == "fail"
    # QA: no test results yet -> blocked
    q = R.request(s, {"repo": "shop", "commit": SHA, "stage": "qa"}, dev.actor, security_gate=gate_ok)
    assert q["status"] == "blocked" and next(x for x in q["checks"] if x["id"] == "quality.tests")["status"] == "fail"
    assert R.gate(s, "shop", SHA, "qa", "ci", security_gate=gate_ok)["decision"] == "block"
    _quality(s)
    q = R.refresh(s, R.get(s, q["id"]), dev.actor, security_gate=gate_ok)
    assert q["status"] == "awaiting_approval"
    with pytest.raises(R.ReleaseError, match="cannot approve"):
        R.review(s, q["id"], "approved", "ok", P("dev", "security_lead"), security_gate=gate_ok, mfa_ok=True)  # same person
    q = R.review(s, q["id"], "approved", "tests and scans clean", lead, security_gate=gate_ok, mfa_ok=True)
    assert q["status"] == "approved"
    g = R.gate(s, "shop", SHA, "qa", "ci", security_gate=gate_ok)
    assert g["decision"] == "allow" and R.get(s, q["id"])["status"] == "promoted"
    # production: DAST against QA and a pen test are required, then two MFA approvals by approver roles
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "dast_target": "shop-qa"}, dev.actor, security_gate=gate_ok)
    fails = {x["id"] for x in p["checks"] if x["status"] == "fail"}
    assert fails == {"dast.run", "pentest"}
    s._pipelines.append({"repo": "shop-qa", "engines": ["dast"], "started": datetime.now(timezone.utc).isoformat()})
    R.record_pentest(s, {"repo": "shop", "tester": "Acme Red Team", "result": "pass", "open": {"medium": 2}}, lead.actor)
    p = R.refresh(s, R.get(s, p["id"]), dev.actor, security_gate=gate_ok)
    assert p["status"] == "awaiting_approval"
    with pytest.raises(R.ReleaseError, match="multi-factor"):
        R.review(s, p["id"], "approved", "ok", lead, security_gate=gate_ok, mfa_ok=False)
    with pytest.raises(R.ReleaseError, match="roles"):
        R.review(s, p["id"], "approved", "ok", P("bob", "developer"), security_gate=gate_ok, mfa_ok=True)
    p = R.review(s, p["id"], "approved", "ok", lead, security_gate=gate_ok, mfa_ok=True)
    assert p["status"] == "awaiting_approval"                              # one of two
    with pytest.raises(R.ReleaseError, match="already approved"):
        R.review(s, p["id"], "approved", "again", lead, security_gate=gate_ok, mfa_ok=True)
    assert R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok)["decision"] == "block"
    p = R.review(s, p["id"], "approved", "ok", approver, security_gate=gate_ok, mfa_ok=True)
    assert p["status"] == "approved"
    # a new critical finding appears after approval: the gate re-checks and blocks
    s._findings.append({"repo": "shop", "status": "open", "severity": "critical", "engine": "sca"})
    g = R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok)
    assert g["decision"] == "block" and "critical" in g["reason"]
    s._findings.clear()
    g = R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok)
    assert g["decision"] == "allow" and R.get(s, p["id"])["status"] == "promoted"
    assert admin.actor not in [a["by"] for a in R.get(s, p["id"])["approvals"]]


def test_failing_checks_block_and_rejection():
    s = Store()
    _quality(s, failed=3, coverage=40)
    q = R.request(s, {"repo": "shop", "commit": SHA, "stage": "qa"}, "dev", security_gate=gate_missing)
    bad = {x["id"]: x for x in q["checks"] if x["status"] == "fail"}
    assert {"security.coverage", "quality.tests", "quality.coverage"} <= set(bad)
    assert "iac" in bad["security.coverage"]["detail"]
    with pytest.raises(R.ReleaseError, match="checks are failing"):
        R.review(s, q["id"], "approved", "ok", P("lead", "security_lead"), security_gate=gate_missing, mfa_ok=True)
    q = R.review(s, q["id"], "rejected", "tests failing", P("lead", "security_lead"), security_gate=gate_missing, mfa_ok=True)
    assert q["status"] == "rejected"
    assert R.gate(s, "shop", SHA, "qa", "ci", security_gate=gate_ok)["decision"] == "block"
    assert R.gate(s, "shop", SHA, "qa", "ci", security_gate=lambda *a: None)["decision"] == "block"


def test_dast_must_be_after_previous_stage_deploy_and_pentest_limits():
    s = Store()
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    s._pipelines.append({"repo": "shop-qa", "engines": ["dast"], "started": old})           # before QA deploy: not counted
    s.save_release_record("promotion", {"id": "q1", "repo": "shop", "commit": SHA, "stage": "qa", "status": "promoted",
                                        "promoted_at": datetime.now(timezone.utc).isoformat(), "requested_at": old,
                                        "approvals": []}, "x", "e")
    _quality(s)
    R.record_pentest(s, {"repo": "shop", "tester": "Acme", "result": "pass", "open": {"high": 1}}, "lead")
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "dast_target": "shop-qa"}, "dev", security_gate=gate_ok)
    chk = {x["id"]: x for x in p["checks"]}
    assert chk["after.qa"]["status"] == "pass"
    assert chk["dast.run"]["status"] == "fail" and "since this build was deployed" in chk["dast.run"]["detail"]
    assert chk["pentest"]["status"] == "fail" and "1 high" in chk["pentest"]["detail"]


def test_stage_rules_validation():
    with pytest.raises(R.ReleaseError, match="listed before"):
        R.validate_stages([{"name": "production", "after": ["qa"]}, {"name": "qa"}])
    with pytest.raises(R.ReleaseError, match="roles"):
        R.validate_stages([{"name": "qa", "approvals": {"count": 1, "roles": ["developer"]}}])
    st = R.validate_stages([{"name": "qa"}, {"name": "staging", "after": ["qa"], "approvals": {"count": 0}},
                            {"name": "production", "after": ["staging"]}])
    assert [x["name"] for x in st] == ["qa", "staging", "production"] and st[2]["pentest"]["required"]
    s = Store()
    R.save_stages(s, [{"name": "qa", "quality": {"min_coverage": 50}}], "admin")
    assert R.stage(s, "qa")["quality"]["min_coverage"] == 50


def test_api_round_trip():
    r = c.get("/api/v1/releases/stages", headers=H)
    assert r.status_code == 200 and [x["name"] for x in r.json()["stages"]] == ["qa", "production"]
    repo, sha = "rel-api-repo", "f" * 40
    assert c.post("/api/scans", headers=H, json={"repo": repo, "commit": sha, "findings": [],
                                                 "engines": ["sast", "sca", "secrets", "iac"]}).status_code == 200
    assert c.post("/api/v1/releases/quality", headers=H, json={"repo": repo, "commit": sha, "tests": {"total": 10, "failed": 0},
                                                               "coverage": 75}).status_code == 200
    r = c.post("/api/v1/releases/promotions", headers=H, json={"repo": repo, "commit": sha, "stage": "qa"})
    assert r.status_code == 200, r.text
    p = r.json()
    assert p["status"] == "awaiting_approval", p["checks"]
    # demo mode has a single identity: it cannot approve its own request
    r = c.post(f"/api/v1/releases/promotions/{p['id']}/review", headers=H, json={"decision": "approved", "note": "looks good"})
    assert r.status_code == 403
    r = c.get("/api/v1/releases/gate", headers=H, params={"repo": repo, "commit": sha, "stage": "qa"})
    assert r.status_code == 200 and r.json()["decision"] == "block"
    assert c.post("/api/v1/releases/pentests", headers=H, json={"repo": repo, "tester": "x", "result": "maybe"}).status_code == 422
    assert any(x["id"] == p["id"] for x in c.get("/api/v1/releases/promotions", headers=H).json()["items"])

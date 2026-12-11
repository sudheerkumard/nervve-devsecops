# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The release manifest: what a release consists of, sealed and hashed; approvals bound to it, the change window and the
targets; the deploy-time check that what ships is what was approved."""
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest  # noqa: E402

from app import releases as R  # noqa: E402
from tests.test_releases import P, Store, gate_ok  # noqa: E402

SHA = "e" * 40
H = {c: c * 64 for c in "123456"}


def seeded(manifest=True, window=False):
    s = Store()
    stages = [{"name": "qa", "quality": {"required": False}, "dast": {"required": False}, "pentest": {"required": False},
               "security": {"required_engines": [], "scope": "all", "allow_warn": True, "max_open": {}},
               "approvals": {"count": 0, "roles": list(R.APPROVER_ROLES), "mode": "people", "valid_days": 7}},
              {"name": "production", "after": ["qa"], "quality": {"required": False}, "dast": {"required": False}, "pentest": {"required": False},
               "security": {"required_engines": [], "scope": "all", "allow_warn": True, "max_open": {}},
               "manifest": {"required": manifest}, "window": {"required": window, "max_hours": 4},
               "approvals": {"count": 1, "roles": list(R.APPROVER_ROLES), "mode": "people", "valid_days": 7, "mfa": False}}]
    R.save_stages(s, stages, "t")
    s.save_release_record("promotion", {"id": "q1", "repo": "shop", "commit": SHA, "stage": "qa", "status": "promoted",
                                        "promoted_at": R._iso(R.now()), "requested_at": R._iso(R.now() - timedelta(days=1))}, "t", "x")
    R.record_artifact(s, {"repo": "shop", "commit": SHA, "name": "Shop.Api.zip", "sha256": H["1"]}, "ci")
    R.record_artifact(s, {"repo": "shop", "commit": SHA, "name": "Shop.Db.dacpac", "sha256": H["2"]}, "ci")
    return s


def seal(s, **kw):
    return R.create_manifest(s, {"repo": "shop", "commit": SHA, "version": "2.4.1", **kw}, "ci")


def test_manifest_seals_registered_artifacts_with_roles_and_a_stable_hash():
    s = seeded()
    m = seal(s, items=[{"name": "shop-web", "digest": "sha256:" + H["3"]}, {"name": "infra.bicep", "sha256": H["4"]}])
    roles = {i["name"]: i["role"] for i in m["items"]}
    assert roles == {"Shop.Api.zip": "application", "Shop.Db.dacpac": "database", "infra.bicep": "infrastructure", "shop-web": "application"}
    assert len(m["hash"]) == 64 and seal(s, items=[{"name": "shop-web", "digest": "sha256:" + H["3"]}, {"name": "infra.bicep", "sha256": H["4"]}])["id"] == m["id"]
    assert len(R.manifests(s, "shop", SHA)) == 1                            # the same content again is not a new manifest
    with pytest.raises(R.ReleaseError, match="differs from what the pipeline registered"):
        seal(s, items=[{"name": "Shop.Api.zip", "sha256": H["5"]}])         # changed after the build
    with pytest.raises(R.ReleaseError, match="role must be"):
        seal(s, items=[{"name": "x.bin", "sha256": H["5"], "role": "kernel"}])
    with pytest.raises(R.ReleaseError, match="at least one item"):
        R.create_manifest(Store(), {"repo": "r", "commit": SHA}, "ci")


def test_a_rebuilt_release_supersedes_and_verification_catches_changes():
    s = seeded()
    m1 = seal(s)
    R.record_artifact(s, {"repo": "shop", "commit": SHA, "name": "Shop.Api.zip", "sha256": H["6"]}, "ci")       # rebuilt
    m2 = seal(s)
    assert m2["hash"] != m1["hash"] and m2["supersedes"] == m1["id"] and R.current_manifest(s, "shop", SHA)["id"] == m2["id"]
    ok = R.verify_manifest(s, "shop", SHA, [{"name": "Shop.Api.zip", "sha256": H["6"]}, {"name": "Shop.Db.dacpac", "sha256": H["2"]}], m2["hash"])
    assert ok["ok"] and ok["manifest"]["hash"] == m2["hash"]
    bad = R.verify_manifest(s, "shop", SHA, [{"name": "Shop.Api.zip", "sha256": H["1"]}, {"name": "extra.dll", "sha256": H["3"]}], m1["hash"])
    assert not bad["ok"] and bad["mismatched"] == ["Shop.Api.zip"] and bad["unexpected"] == ["extra.dll"] and bad["missing"] == ["Shop.Db.dacpac"]
    assert "replaced after it was approved" in bad["reason"]
    assert not R.verify_manifest(s, "shop", "f" * 40, [])["ok"]


def test_stage_can_require_a_manifest():
    s = seeded()
    st = R.stage(s, "production")
    c = next(c for c in R.evaluate(s, "shop", SHA, st, security_gate=gate_ok) if c["id"] == "manifest")
    assert c["status"] == "fail" and "myelin manifest create" in c["detail"]
    seal(s)
    c = next(c for c in R.evaluate(s, "shop", SHA, st, security_gate=gate_ok) if c["id"] == "manifest")
    assert c["status"] == "pass" and "database" in c["detail"] and "2.4.1" in c["detail"]


def test_approvals_are_bound_to_the_manifest_and_stop_counting_when_it_changes():
    s = seeded()
    seal(s)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, "dev", security_gate=gate_ok)
    assert p["status"] == "awaiting_approval" and p["manifest"]["version"] == "2.4.1"
    p = R.review(s, p["id"], "approved", "looks good", P("lead", "security_lead"), security_gate=gate_ok, mfa_ok=True)
    assert p["status"] == "approved" and p["approvals"][0]["binding"] == p["binding"]
    R.record_artifact(s, {"repo": "shop", "commit": SHA, "name": "Shop.Api.zip", "sha256": H["6"]}, "ci")        # swapped after approval
    seal(s)
    p = R.refresh(s, R.get(s, p["id"]), "dev", security_gate=gate_ok)
    assert p["status"] == "awaiting_approval"
    appr = next(c for c in p["checks"] if c["id"] == "approvals")
    assert "no longer count" in appr["detail"]
    g = R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok, record=False)
    assert g["decision"] == "block"
    p = R.review(s, p["id"], "approved", "re-reviewed the new build", P("lead2", "security_lead"), security_gate=gate_ok, mfa_ok=True)
    assert p["status"] == "approved"


def test_review_refuses_a_release_that_changed_since_it_was_opened():
    s = seeded()
    seal(s)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, "dev", security_gate=gate_ok)
    R.record_artifact(s, {"repo": "shop", "commit": SHA, "name": "Shop.Api.zip", "sha256": H["6"]}, "ci")
    seal(s)                                                                    # manifest changes after the page was evaluated
    with pytest.raises(R.ReleaseError, match="re-evaluate"):
        R.review(s, p["id"], "approved", "ok", P("lead", "security_lead"), security_gate=gate_ok, mfa_ok=True)


def test_gate_blocks_a_replaced_manifest_and_wrong_files():
    s = seeded()
    m = seal(s)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, "dev", security_gate=gate_ok)
    R.review(s, p["id"], "approved", "ok", P("lead", "security_lead"), security_gate=gate_ok, mfa_ok=True)
    g = R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok, record=False, manifest_hash_seen="0" * 64)
    assert g["decision"] == "block" and "manifest" in g["reason"]
    g = R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok, record=False, manifest_hash_seen=m["hash"])
    assert g["decision"] == "allow"


def test_change_window_is_required_bounded_and_enforced_at_the_gate():
    s = seeded(manifest=False, window=True)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, "dev", security_gate=gate_ok)
    assert next(c for c in p["checks"] if c["id"] == "window")["status"] == "fail" and p["status"] == "blocked"
    start = R.now() + timedelta(hours=1)
    with pytest.raises(R.ReleaseError, match="at most 4 hours"):
        R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "window_start": start, "window_end": start + timedelta(hours=9)}, "dev", security_gate=gate_ok)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production", "window_start": start, "window_end": start + timedelta(hours=2),
                      "targets": ["prod-iis", "prod-azure"]}, "dev", security_gate=gate_ok)
    assert p["status"] == "awaiting_approval" and p["targets"] == ["prod-azure", "prod-iis"]
    p = R.review(s, p["id"], "approved", "ok", P("lead", "security_lead"), security_gate=gate_ok, mfa_ok=True)
    g = R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok, record=False)
    assert g["decision"] == "block" and "opens" in g["reason"]                     # approved, but not yet inside the window
    p = R.get(s, p["id"])
    p["window"] = {"start": R._iso(R.now() - timedelta(minutes=5)), "end": R._iso(R.now() + timedelta(hours=1))}
    s.save_release_record("promotion", p, "t", "x")
    # moving the window after approval means the approval no longer applies
    p = R.refresh(s, R.get(s, p["id"]), "dev", security_gate=gate_ok)
    assert p["status"] == "awaiting_approval"
    # a hotfix is not held to the window
    assert R.in_window({"hotfix": True}, {"window": {"required": True}})[0]


def test_a_repeated_cab_decision_changes_nothing_and_the_requester_cannot_decide():
    s = seeded(manifest=False)
    st = R.stage(s, "production")
    st["approvals"]["mode"] = "change"
    R.save_stages(s, [R.stage(s, "qa"), st], "t")
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, "dev", security_gate=gate_ok)
    a = R.change_decision(s, p["id"], "approved", "cab-chair", "CHG1", "ok", security_gate=gate_ok)
    b = R.change_decision(s, p["id"], "approved", "cab-chair", "CHG1", "ok", security_gate=gate_ok)
    assert len([x for x in b["approvals"] if x.get("source") == "change"]) == 1 and a["status"] == b["status"] == "approved"
    with pytest.raises(R.ReleaseError, match="cannot approve its change request"):
        R.change_decision(s, p["id"], "approved", "dev", "CHG2", "ok", security_gate=gate_ok)


def test_api_and_cli_round_trip(tmp_path, monkeypatch):
    import argparse

    from fastapi.testclient import TestClient

    from app import main
    c = TestClient(main.app)
    hd = {"X-API-Key": "nm_demo_9f2c41e7b8"}
    repo, commit = "manifest-api-repo", "a" * 40
    body = {"repo": repo, "commit": commit, "version": "1.0.0", "items": [{"name": "app.zip", "sha256": H["1"], "role": "application"},
                                                                          {"name": "db.sql", "sha256": H["2"]}]}
    r = c.post("/api/v1/releases/manifests", json=body, headers=hd)
    assert r.status_code == 201, r.text
    assert {i["role"] for i in r.json()["items"]} == {"application", "database"}
    cur = c.get("/api/v1/releases/manifests", params={"repo": repo, "commit": commit}, headers=hd).json()
    assert cur["current"]["hash"] == r.json()["hash"] and len(cur["history"]) == 1
    v = c.post("/api/v1/releases/manifests/verify", headers=hd,
               json={"repo": repo, "commit": commit, "hash": r.json()["hash"], "items": [{"name": "app.zip", "sha256": H["1"]}, {"name": "db.sql", "sha256": H["2"]}]})
    assert v.json()["ok"]
    assert c.post("/api/v1/releases/manifests", json={**body, "items": [{"name": "x", "sha256": "bad"}]}, headers=hd).status_code == 422
    p = c.post("/api/v1/releases/promotions", headers=hd, json={"repo": repo, "commit": commit, "stage": "qa", "targets": ["prod-a"]})
    assert p.status_code == 200 and p.json()["targets"] == ["prod-a"] and p.json()["binding"]
    # the command line seals and verifies files on disk
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "engine"))
    from myelin_engine import release_cli as RC
    f = tmp_path / "pkg.zip"
    f.write_bytes(b"hello")
    calls = []
    monkeypatch.setattr(RC, "_api", lambda server, method, path, body=None: calls.append((path, body)) or (
        {"items": [{"role": "application"}], "hash": "h" * 64, "version": "1"} if path.endswith("manifests") else {"ok": True, "reason": "ok", "manifest": {"hash": "h"}}))
    monkeypatch.setattr(RC, "_server", lambda a: "http://x")
    ns = argparse.Namespace(action="create", repo="shop", commit=commit, server=None, version="1", item=[f"{f}=application"], image=["web@sha256:" + H["3"]],
                            only_listed=False, hash=None)
    assert RC.cmd_manifest(ns) == 0
    items = calls[0][1]["items"]
    assert items[0]["name"] == "pkg.zip" and len(items[0]["sha256"]) == 64 and items[1] == {"name": "web", "digest": "sha256:" + H["3"], "role": "application"}
    ns.action = "verify"
    assert RC.cmd_manifest(ns) == 0 and calls[1][0].endswith("manifests/verify")


def _deploy(s, commit=SHA, env="prod-iis", tree=None):
    s.save_release_record("promotion", {"id": "p-" + commit[:4], "repo": "shop", "commit": commit, "stage": "production", "status": "promoted",
                                        "promoted_at": R._iso(R.now()), "requested_at": R._iso(R.now())}, "t", "x")
    return R.record_deployment(s, {"repo": "shop", "commit": commit, "stage": "production", "outcome": "success", "environment": env, "tree_hash": tree}, "ci")


def test_drift_and_unauthorised_changes_are_found_by_comparing_with_the_last_approved_deployment():
    s = seeded()
    seen = []
    R.AFTER_OBSERVED.append(lambda st, o, a: seen.append(o["status"]))
    try:
        assert R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "stage": "production", "commit": SHA}, "agent")["status"] == "unauthorised"   # never deployed
        _deploy(s, tree="a" * 64)
        ok = R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "commit": SHA, "tree_hash": "a" * 64}, "agent")
        assert ok["status"] == "in_sync"
        manual = R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "commit": SHA, "tree_hash": "b" * 64}, "agent")
        assert manual["status"] == "drift" and "manual change" in manual["reason"]
        again = R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "commit": SHA, "tree_hash": "b" * 64}, "agent")
        assert again["id"] == manual["id"] and again["since"] == manual["since"]
        other = "9" * 40
        rogue = R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "commit": other}, "agent")
        assert rogue["status"] == "unauthorised" and "never passed" in rogue["reason"]
        s.save_release_record("promotion", {"id": "p-9", "repo": "shop", "commit": other, "stage": "production", "status": "promoted",
                                            "promoted_at": R._iso(R.now()), "requested_at": R._iso(R.now())}, "t", "x")
        late = R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "commit": other}, "agent")
        assert late["status"] == "drift" and "not reported" in late["reason"]
    finally:
        R.AFTER_OBSERVED.pop()
    assert seen == ["unauthorised", "drift", "unauthorised", "drift"]                  # an alert only when something new is found
    rep = R.drift_report(s)
    assert rep["counts"]["drift"] == 1 and len(rep["items"]) == 1
    with pytest.raises(R.ReleaseError):
        R.record_observed(s, {"repo": "shop"}, "agent")


def test_observed_files_are_checked_against_the_manifest(tmp_path):
    s = seeded()
    seal(s)
    _deploy(s)
    good = [{"name": "Shop.Api.zip", "sha256": H["1"]}]
    assert R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "commit": SHA, "items": good}, "a")["status"] == "in_sync"
    bad = R.record_observed(s, {"repo": "shop", "environment": "prod-iis", "commit": SHA, "items": [{"name": "Shop.Api.zip", "sha256": H["5"]}]}, "a")
    assert bad["status"] == "drift" and "changed since the build" in bad["reason"]
    from myelin_engine import release_cli as RC                                           # the directory hash ignores excluded files
    (tmp_path / "web.config").write_text("a")
    (tmp_path / "app.log").write_text("noise")
    h1 = RC._tree_hash(str(tmp_path), ["*.log"])
    (tmp_path / "app.log").write_text("more noise")
    assert RC._tree_hash(str(tmp_path), ["*.log"]) == h1
    (tmp_path / "web.config").write_text("changed")
    assert RC._tree_hash(str(tmp_path), ["*.log"]) != h1


def test_g0_classification_is_required_and_the_threat_model_must_be_fresh():
    s = seeded()
    st = R.stage(s, "production")
    st["classification"] = {"required": True, "threat_model_for": ["high", "critical"], "max_age_days": 365}
    chk = lambda: next(c for c in R.evaluate(s, "shop", SHA, st, security_gate=gate_ok) if c["id"] == "classification")  # noqa: E731
    assert chk()["status"] == "fail" and "myelin classify" in chk()["detail"]
    R.record_classification(s, {"repo": "shop", "criticality": "low", "data_classification": "internal", "owner": "payments team"}, "owner")
    assert chk()["status"] == "pass"                                                  # low criticality needs no threat model
    R.record_classification(s, {"repo": "shop", "criticality": "critical", "data_classification": "restricted", "owner": "payments team"}, "owner")
    assert chk()["status"] == "fail" and "no threat model review" in chk()["detail"] or "none is recorded" in chk()["detail"]
    old = (R.now() - timedelta(days=500)).date().isoformat()
    R.record_classification(s, {"repo": "shop", "criticality": "critical", "data_classification": "restricted", "owner": "payments team",
                                "threat_model": {"reviewed_at": old, "url": "https://wiki/tm"}}, "owner")
    assert chk()["status"] == "fail" and "older than 365 days" in chk()["detail"]
    R.record_classification(s, {"repo": "shop", "criticality": "critical", "data_classification": "restricted", "owner": "payments team",
                                "threat_model": {"reviewed_at": R.now().date().isoformat()}}, "owner")
    assert chk()["status"] == "pass"
    for bad, msg in (({"criticality": "huge"}, "criticality"), ({"data_classification": "secret"}, "data_classification"), ({"owner": ""}, "owner")):
        with pytest.raises(R.ReleaseError, match=msg):
            R.record_classification(s, {"repo": "shop", "criticality": "low", "data_classification": "internal", "owner": "x", **bad}, "o")


def test_break_glass_waives_approvals_but_never_security_evidence():
    s = seeded()
    seal(s)
    R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, "dev", security_gate=gate_ok)
    assert R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok, record=False)["decision"] == "block"
    for bad, msg in (({"reason": "short"}, "why this cannot wait"), ({"incident": ""}, "incident"), ({"hours": 9}, "at most 4")):
        with pytest.raises(R.ReleaseError, match=msg):
            R.record_emergency(s, {"repo": "shop", "commit": SHA, "stage": "production", "reason": "payment outage, rollback is not possible",
                                   "incident": "INC0012345", **bad}, "oncall")
    seen = []
    R.AFTER_EMERGENCY.append(lambda st, e, a: seen.append(e["status"]))
    e = R.record_emergency(s, {"repo": "shop", "commit": SHA, "stage": "production", "reason": "payment outage, rollback is not possible",
                               "incident": "INC0012345", "hours": 1}, "oncall")
    g = R.gate(s, "shop", SHA, "production", "ci", security_gate=gate_ok)
    assert g["decision"] == "allow" and g["emergency"]["incident"] == "INC0012345"
    assert seen == ["active", "used"] and R.emergency_report(s)["open_reviews"] == 1
    with pytest.raises(R.ReleaseError, match="someone other"):
        R.review_emergency(s, e["id"], "the rollback script was broken; fixing it", "oncall")
    R.review_emergency(s, e["id"], "the rollback script was broken; fixing it", "lead")
    assert R.emergency_report(s)["open_reviews"] == 0
    R.AFTER_EMERGENCY.pop()


def test_break_glass_does_not_cover_a_failed_security_check_or_an_expired_grant():
    s = seeded()
    seal(s)
    R.request(s, {"repo": "shop", "commit": SHA, "stage": "production"}, "dev", security_gate=lambda *a, **k: {"decision": "fail", "reason": "critical", "counts": {}})
    e = R.record_emergency(s, {"repo": "shop", "commit": SHA, "stage": "production", "reason": "payment outage, rollback is not possible",
                               "incident": "INC1"}, "oncall")
    assert R.gate(s, "shop", SHA, "production", "ci", security_gate=lambda *a, **k: {"decision": "fail", "reason": "critical", "counts": {}})["decision"] == "block"
    e["expires_at"] = R._iso(R.now() - timedelta(minutes=1))
    s.save_release_record("emergency", e, "t", "x")
    assert R.active_emergency(s, "shop", SHA, "production") is None

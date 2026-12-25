# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""End-to-end automation: one build walks the whole automated change-management pipeline for a production stage that
uses every new capability together — freeze calendar, pre-approved standard change (no CAB), reversible database
migrations, canary metric analysis, and deploy/last-good rollback."""
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from app import releases as R  # noqa: E402
from test_releases import SHA, Store, gate_ok  # noqa: E402

PROD = [{"name": "prod", "label": "Production", "after": [],
         "approvals": {"mode": "change", "count": 0},       # production normally goes to the CAB …
         "quality": {"required": False},
         "database": {"required": True, "require_rollback": True, "require_tested": True},
         "rollout": {"type": "canary", "steps": [{"weight": 10, "pause_seconds": 0}, {"weight": 50, "pause_seconds": 0}],
                     "analysis": {"provider": "prometheus", "address": "http://prom",
                                  "queries": [{"name": "error_rate", "query": "rate(errors[5m])", "max": 0.01},
                                              {"name": "success_rate", "query": "rate(ok[5m])", "min": 0.99}]}}}]
NEXT = "feedc0ffee" + "0" * 30                               # a second, newer build


def test_full_automated_change_lifecycle():
    s = Store()
    R.save_stages(s, PROD, "admin")

    # 1) the build's database migrations are registered with tested rollbacks (expand-contract)
    R.record_migrations(s, {"repo": "shop", "commit": SHA, "items": [
        {"name": "0001_expand_add_col", "down": "0001_down.sql", "tested": True, "phase": "expand"},
        {"name": "0002_contract_drop_old", "down": "0002_down.sql", "tested": True, "phase": "contract"}]}, "ci")

    # 2) a pre-approved standard change covers routine web deploys of this repo to production
    R.save_standard_changes(s, [{"name": "Routine web deploy", "repos": ["shop*"], "stages": ["prod"]}], "admin")

    # 3) a change freeze is on -> the promotion is blocked, even though everything else is green
    now = R.now()
    R.save_freeze(s, [{"name": "Year-end freeze", "start": R._iso(now - timedelta(days=1)),
                       "end": R._iso(now + timedelta(days=3)), "reason": "peak season"}], "admin")
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "prod"}, "dev", security_gate=gate_ok)
    assert p["status"] == "blocked"
    assert next(c for c in p["checks"] if c["id"] == "freeze")["status"] == "fail"
    assert R.gate(s, "shop", SHA, "prod", "ci", security_gate=gate_ok)["decision"] == "block"

    # 4) freeze lifts -> the standard change pre-approves it without the CAB, and the DB check confirms reversibility
    R.save_freeze(s, [], "admin")
    p = R.refresh(s, R.get(s, p["id"]), "dev", security_gate=gate_ok)
    assert p["status"] == "approved"
    assert p["standard_change"]["name"] == "Routine web deploy"
    assert not any(a.get("source") == "change" and not a.get("standard") for a in p["approvals"])   # no human CAB sign-off
    assert next(c for c in p["checks"] if c["id"] == "database")["status"] == "pass"

    # 5) the deployment gate now allows it
    g = R.gate(s, "shop", SHA, "prod", "ci", security_gate=gate_ok)
    assert g["decision"] == "allow"

    # 6) canary analysis: a healthy build passes every step; a regression is caught and would abort
    plan = R.rollout_plan(s, "prod")
    assert plan["type"] == "canary" and [st["weight"] for st in plan["steps"]] == [10, 50]
    assert R.analyze_rollout(plan["analysis"], {"error_rate": 0.001, "success_rate": 0.999})["ok"] is True
    assert R.analyze_rollout(plan["analysis"], {"error_rate": 0.20, "success_rate": 0.999})["ok"] is False

    # 7) record the successful production deployment, then a failed newer one -> last-good is the healthy build (rollback target)
    R.record_deployment(s, {"repo": "shop", "commit": SHA, "stage": "prod", "outcome": "success",
                            "environment": "prod-k8s", "health": {"status": "healthy"}}, "ci")
    R.record_deployment(s, {"repo": "shop", "commit": NEXT, "stage": "prod", "outcome": "failure",
                            "environment": "prod-k8s"}, "ci")
    good = R.last_good(s, "shop", "prod", exclude=NEXT, environment="prod-k8s")
    assert R.same_commit(good["commit"], SHA)

    # 8) DORA reflects the deployments
    d = R.dora(s, 30, "prod", "")
    assert d["deployments"] >= 2 and d["failed"] >= 1 and d["change_failure_rate"]["percent"] > 0


def test_database_gate_blocks_an_irreversible_build_end_to_end():
    s = Store()
    R.save_stages(s, PROD, "admin")
    R.save_standard_changes(s, [{"name": "Routine", "repos": ["shop*"], "stages": ["prod"]}], "admin")
    R.record_migrations(s, {"repo": "shop", "commit": SHA, "items": [{"name": "0001_add", "tested": True}]}, "ci")  # no down
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "prod"}, "dev", security_gate=gate_ok)
    assert p["status"] == "blocked"                       # irreversible DB change is caught before any approval
    assert "standard_change" not in p                     # and the standard change does not pre-approve a failing build

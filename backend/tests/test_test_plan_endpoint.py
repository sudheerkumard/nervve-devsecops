# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The test planner reads a registered target and returns hypotheses without contacting it."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

c = TestClient(app)
H = {"X-API-Key": "nm_demo_9f2c41e7b8"}


def test_plan_from_inline_spec_contacts_nothing():
    spec = {"paths": {"/orders/{id}": {"get": {"security": [{"b": []}]}, "delete": {"security": [{"b": []}]}}}}
    # 192.0.2.1 is a documentation address: any attempt to reach it would hang or fail, and the plan must not try
    t = c.post("/api/v1/dast/targets", headers=H, json={"name": "plan-target", "base_url": "http://192.0.2.1:9", "spec": spec,
               "identities": [{"name": "alice", "role": "user", "headers": {"Authorization": "Bearer x"}},
                              {"name": "bob", "role": "user", "headers": {"Authorization": "Bearer y"}}]})
    assert t.status_code == 201, t.text
    r = c.get(f"/api/v1/dast/targets/{t.json()['id']}/test-plan", headers=H)
    assert r.status_code == 200
    plan = r.json()
    assert plan["runs_nothing"] and plan["operations"] == 2 and plan["identities"] == 2
    assert {"API1", "API5"} <= {h["category"] for h in plan["hypotheses"]}
    assert "Bearer" not in r.text                                                             # credentials never appear in a plan
    assert c.get("/api/v1/dast/targets/does-not-exist/test-plan", headers=H).status_code in (404, 422)

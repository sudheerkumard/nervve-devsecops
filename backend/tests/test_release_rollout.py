# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Progressive delivery: canary step/analysis validation and the metric evaluator that aborts a bad rollout."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import pytest  # noqa: E402
from app import releases as R  # noqa: E402
from test_releases import Store  # noqa: E402


def test_validate_canary_steps_and_queries():
    r = R.validate_rollout({"type": "canary", "steps": [{"weight": 10, "pause_seconds": 60}, {"weight": 50}],
                            "analysis": {"provider": "prometheus", "address": "http://prom",
                                         "queries": [{"name": "error_rate", "query": "x", "max": 0.01},
                                                     {"name": "p95", "query": "y", "max": 300}]}})
    assert r["type"] == "canary" and [s["weight"] for s in r["steps"]] == [10, 50]
    assert r["steps"][1]["pause_seconds"] == 60                    # default applied
    assert len(r["analysis"]["queries"]) == 2


def test_validate_rejects_bad_rollouts():
    with pytest.raises(R.ReleaseError):
        R.validate_rollout({"type": "canary", "steps": []})                       # canary with no steps
    with pytest.raises(R.ReleaseError):
        R.validate_rollout({"type": "canary", "steps": [{"weight": 50}, {"weight": 30}]})   # not increasing
    with pytest.raises(R.ReleaseError):
        R.validate_rollout({"type": "canary", "steps": [{"weight": 10}],
                            "analysis": {"provider": "prometheus", "queries": [{"name": "e", "query": "x"}]}})  # no threshold
    with pytest.raises(R.ReleaseError):
        R.validate_rollout({"type": "canary", "steps": [{"weight": 150}]})        # weight out of range


def test_analyze_passes_within_thresholds_and_fails_outside():
    analysis = {"queries": [{"name": "error_rate", "query": "x", "max": 0.01},
                            {"name": "success", "query": "y", "min": 0.99}]}
    good = R.analyze_rollout(analysis, {"error_rate": 0.002, "success": 0.995})
    assert good["ok"] is True
    bad = R.analyze_rollout(analysis, {"error_rate": 0.05, "success": 0.995})
    assert bad["ok"] is False and any(not c["ok"] and c["name"] == "error_rate" for c in bad["checks"])


def test_analyze_fails_closed_on_a_missing_metric():
    analysis = {"queries": [{"name": "error_rate", "query": "x", "max": 0.01}]}
    v = R.analyze_rollout(analysis, {})            # scrape returned nothing
    assert v["ok"] is False and "failing closed" in v["checks"][0]["detail"]


def test_rollout_plan_round_trips_through_stage_config():
    s = Store()
    R.save_stages(s, [{"name": "prod", "label": "Prod", "after": [],
                       "rollout": {"type": "canary", "steps": [{"weight": 20, "pause_seconds": 30}],
                                   "analysis": {"provider": "prometheus", "address": "http://p",
                                                "queries": [{"name": "e", "query": "q", "max": 1}]}}}], "admin")
    plan = R.rollout_plan(s, "prod")
    assert plan["type"] == "canary" and plan["steps"][0]["weight"] == 20
    assert plan["analysis"]["queries"][0]["name"] == "e"

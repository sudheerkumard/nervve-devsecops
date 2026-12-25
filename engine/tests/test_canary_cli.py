# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""`myelin canary` drives a stage's canary steps, analyses metrics via the platform, and auto-aborts + rolls back on
a bad metric. The platform and metrics are stubbed here so the orchestration itself is under test."""
import argparse

from myelin_engine import release_cli as RC


def _args():
    return argparse.Namespace(server="http://platform", repo="shop", stage="production", environment="test",
                              commit="abc1234def", artifact="v2", config="deploy.yaml", var=None, metrics_address="http://prom",
                              no_wait=True, watch_seconds=0, interval=1, max_failures=0, exclude="")


def _patch(monkeypatch, verdict_ok, cmds):
    cfg = {"environments": {"test": {"weight": "setweight {weight}", "deploy": "deploy {artifact}",
                                     "rollback": "rollback {commit}"}}, "vars": {}}
    monkeypatch.setattr(RC, "_load_deploy_config", lambda path: (cfg, "deploy.yaml"))
    monkeypatch.setattr(RC, "_prom_query", lambda addr, q: 0.5)
    monkeypatch.setattr(RC, "_report_deployment", lambda *a, **k: None)

    def fake_api(server, method, path, body=None):
        if "rollout/analyze" in path:
            return {"ok": verdict_ok, "checks": [{"name": "error_rate", "ok": verdict_ok, "detail": "x"}]}
        if "releases/rollout" in path:
            return {"stage": "production", "type": "canary",
                    "steps": [{"weight": 10, "pause_seconds": 0}, {"weight": 50, "pause_seconds": 0}],
                    "analysis": {"provider": "prometheus", "address": "http://prom",
                                 "queries": [{"name": "error_rate", "query": "x", "max": 1}]}}
        if "last-good" in path:
            return {"commit": "oldcommit1", "artifact": "v1"}
        return {}
    monkeypatch.setattr(RC, "_api", fake_api)
    monkeypatch.setattr(RC.subprocess, "call", lambda cmd, shell=False: (cmds.append(cmd), 0)[1])


def test_healthy_canary_walks_all_steps_then_promotes(monkeypatch):
    cmds = []
    _patch(monkeypatch, True, cmds)
    rc = RC.cmd_canary(_args())
    assert rc == 0
    assert "setweight 10" in cmds and "setweight 50" in cmds      # both canary steps ran
    assert any(c.startswith("deploy ") for c in cmds)             # promoted to full weight
    assert not any(c.startswith("rollback") for c in cmds)        # no rollback on a healthy canary


def test_bad_metric_aborts_and_rolls_back(monkeypatch):
    cmds = []
    _patch(monkeypatch, False, cmds)
    RC.cmd_canary(_args())
    assert "setweight 10" in cmds                                 # first step ran
    assert "setweight 50" not in cmds                             # never advanced after the bad metric
    assert any(c.startswith("rollback") for c in cmds)            # rolled back to last-good
    assert not any(c.startswith("deploy ") for c in cmds)         # never promoted

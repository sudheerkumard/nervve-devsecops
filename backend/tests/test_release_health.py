# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""G6 post-deploy verification and rollback target: unhealthy checks turn a deployment into a failure, `last-good` names
the version to restore, and the CLI watches live endpoints."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest  # noqa: E402

from app import releases as R  # noqa: E402
from tests.test_releases import Store  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "engine"))
from myelin_engine import release_cli as RC  # noqa: E402

A, B, C = "a" * 40, "b" * 40, "c" * 40


def dep(s, sha, outcome="success", **kw):
    return R.record_deployment(s, {"repo": "shop", "commit": sha, "stage": "production", "outcome": outcome,
                                   "environment": "prod-azure", **kw}, "ci")


def test_unhealthy_checks_turn_success_into_failure():
    s = Store()
    d = dep(s, A, health={"checks": [{"name": "https://shop/health", "status": "fail", "detail": "HTTP 503"}]})
    assert d["outcome"] == "failure" and d["health"]["status"] == "unhealthy" and "https://shop/health" in d["note"]
    ok = dep(s, B, artifact="shop:1.4.2", health={"checks": [{"name": "smoke", "status": "pass"}]})
    assert ok["outcome"] == "success" and ok["health"]["status"] == "healthy" and ok["artifact"] == "shop:1.4.2"
    assert dep(s, C)["health"]["status"] == "unknown"                     # no checks reported: nothing assumed
    assert R.dora(s, 30)["failed"] == 1                                    # and DORA counts the failed verification


def test_last_good_skips_failed_unhealthy_and_the_excluded_commit():
    s = Store()
    with pytest.raises(R.ReleaseError, match="nothing to roll back"):
        R.last_good(s, "shop", "production")
    dep(s, A, artifact="shop:1.0")
    dep(s, B, health={"status": "unhealthy"})                              # reported success but unhealthy
    dep(s, C, outcome="failure")
    g = R.last_good(s, "shop", "production", exclude=C)
    assert g["commit"] == A and g["artifact"] == "shop:1.0" and g["current"]["commit"] == C and g["current"]["outcome"] == "failure"
    dep(s, "d" * 40, artifact="shop:1.1")
    assert R.last_good(s, "shop", "production", exclude="d" * 40)["commit"] == A
    assert R.last_good(s, "shop", "production", environment="prod-azure")["commit"] == "d" * 40
    with pytest.raises(R.ReleaseError):
        R.last_good(s, "shop", "production", environment="prod-onprem")


def test_deployment_hooks_never_break_the_record(monkeypatch):
    s, seen = Store(), []
    monkeypatch.setattr(R, "AFTER_DEPLOYMENT", [lambda st, d, who: seen.append(d["outcome"]), lambda *a: 1 / 0])
    assert dep(s, A, outcome="rolled_back", rolled_back_to=B)["rolled_back_to"] == B
    assert seen == ["rolled_back"]


def test_watch_probes_until_the_window_ends_and_tolerates_failures():
    calls, clock = [], {"t": 0.0}

    def probe(url, expect):
        calls.append(url)
        return (False, "HTTP 503") if url.endswith("/bad") and len(calls) % 4 == 2 else (True, "HTTP 200")
    import time as _t
    monkey = _t.monotonic
    _t.monotonic = lambda: clock["t"]
    try:
        out = RC.watch(["https://x/ok", "https://x/bad"], 200, seconds=90, interval=30, max_failures=0,
                       sleep=lambda n: clock.__setitem__("t", clock["t"] + n), probe=probe)
        assert len(calls) == 8 and out[0]["status"] == "pass" and out[1]["status"] == "fail" and "failed probe" in out[1]["detail"]
        calls.clear(); clock["t"] = 0.0
        out = RC.watch(["https://x/bad"], 200, seconds=90, interval=30, max_failures=5,
                       sleep=lambda n: clock.__setitem__("t", clock["t"] + n), probe=probe)
        assert out[0]["status"] == "pass"
        calls.clear()
        assert len(RC.watch(["https://x/ok"], 200, seconds=0, probe=probe)) == 1 and calls == ["https://x/ok"]   # no window: one pass
    finally:
        _t.monotonic = monkey


def test_cli_deployed_exits_3_when_unhealthy_and_last_good_prints_the_commit(monkeypatch, capsys):
    s = Store()
    sent = {}

    def fake_api(server, method, path, body=None):
        if method == "POST":
            sent.update(body)
            return R.record_deployment(s, body, "ci")
        return R.last_good(s, "shop", "production", exclude=C)
    monkeypatch.setattr(RC, "_api", fake_api)
    monkeypatch.setenv("MYELIN_SERVER", "https://x")
    dep(s, A, artifact="shop:1.0")
    monkeypatch.setattr(RC, "watch", lambda *a, **k: [{"name": "https://shop/health", "status": "fail", "detail": "HTTP 500"}])
    import argparse
    sub = argparse.ArgumentParser().add_subparsers(dest="cmd")
    RC.add_arguments(sub)
    root = argparse.ArgumentParser(); sp = root.add_subparsers(dest="cmd"); RC.add_arguments(sp)
    a = root.parse_args(["deployed", "--repo", "shop", "--commit", C, "--stage", "production", "--outcome", "success",
                         "--probe", "https://shop/health", "--health-check", "smoke=pass", "--artifact", "shop:1.1"])
    assert RC.cmd_deployed(a) == 3
    assert sent["health"]["checks"][0] == {"name": "smoke", "status": "pass", "detail": "reported by the pipeline"} and sent["artifact"] == "shop:1.1"
    assert "exit 3" in capsys.readouterr().err
    g = root.parse_args(["last-good", "--repo", "shop", "--format", "artifact"])
    assert RC.cmd_last_good(g) == 0 and capsys.readouterr().out.strip() == "shop:1.0"
    bad = root.parse_args(["deployed", "--repo", "shop", "--commit", C, "--stage", "production", "--outcome", "success", "--health-check", "x=maybe"])
    assert RC.cmd_deployed(bad) == 2

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Learning from triage: repeated decisions become a suggested memory; once approved it applies to new findings,
never to proven, KEV or critical ones."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient  # noqa: E402

from app import ai, main, triage_memory as TM  # noqa: E402

c = TestClient(main.app)
H = {"X-API-Key": "nm_demo_9f2c41e7b8"}
RULE = "NM-TEST-MEM-001"


def _f(i, path, sev="medium", **kw):
    return {"engine": "sast", "rule_id": RULE, "title": f"Test memory rule {i}", "severity": sev, "file": path,
            "line": i, "evidence": f"x{i}", **kw}


def _upload(fs, repo="mem-repo"):
    r = c.post("/api/scans", headers=H, json={"repo": repo, "findings": fs, "engines": []})
    assert r.status_code == 200, r.text
    return r.json()


def _ids(repo="mem-repo"):
    items = c.get("/api/findings", headers=H, params={"status": "all", "repo": repo, "limit": 1000}).json()["items"]
    return {f["file"]: f for f in items if f.get("rule_id") == RULE}


def test_learn_approve_apply_and_protect():
    _upload([_f(1, "svc/testdata/a.py"), _f(2, "svc/testdata/b.py"), _f(3, "svc/testdata/c.py", "critical")])
    fs = _ids()
    assert all("verification" in f for f in fs.values())
    first = c.post(f"/api/findings/{fs['svc/testdata/a.py']['id']}/status", headers=H,
                   json={"status": "suppressed", "reason": "fixture data used by unit tests"}).json()
    assert "memory_suggestion" not in first
    second = c.post(f"/api/findings/{fs['svc/testdata/b.py']['id']}/status", headers=H,
                    json={"status": "suppressed", "reason": "fixture data used by unit tests"}).json()
    sug = second["memory_suggestion"]
    assert sug["status"] == "suggested" and sug["decisions"] == 2
    mems = c.get("/api/v1/triage/memories", headers=H).json()["memories"]
    m = next(x for x in mems if x["id"] == sug["id"])
    assert m["match"] == {"rule_id": RULE, "engine": "sast", "repo": "mem-repo", "path_prefix": "svc/testdata/"}
    assert m["preview"]["protected"] == 1                     # the critical one would only get advice
    ok = c.post(f"/api/v1/triage/memories/{m['id']}/approve", headers=H, json={"mode": "auto"}).json()
    assert ok["status"] == "active" and ok["applied_now"] == 0
    assert _ids()["svc/testdata/c.py"]["status"] == "open"
    _upload([_f(9, "svc/testdata/new.py"), _f(10, "svc/testdata/hot.py", "critical"), _f(11, "src/real.py")])
    fs = _ids()
    assert fs["svc/testdata/new.py"]["status"] == "suppressed" and fs["svc/testdata/new.py"]["memory"]["id"] == m["id"]
    assert fs["svc/testdata/hot.py"]["status"] == "open" and fs["svc/testdata/hot.py"]["memory"]["id"] == m["id"]
    assert fs["src/real.py"]["status"] == "open" and not fs["src/real.py"].get("memory")
    assert c.post(f"/api/v1/triage/memories/{m['id']}/disable", headers=H).json()["status"] == "disabled"
    _upload([_f(12, "svc/testdata/later.py")])
    assert _ids()["svc/testdata/later.py"]["status"] == "open"
    assert c.delete(f"/api/v1/triage/memories/{m['id']}", headers=H).status_code == 200


def test_manual_memory_and_scope():
    f = _f(1, "pkg/x.py")
    assert TM.scope_of([f, _f(2, "pkg/sub/y.py")])["path_prefix"] == "pkg/"
    assert "path_prefix" not in TM.scope_of([f, _f(2, "z.py")])
    assert TM.protected({"verification": {"proven": True}}) and TM.protected({"kev": True}) and not TM.protected({"severity": "high"})
    _upload([_f(20, "lib/gen/x.py")], repo="mem-repo-2")
    fid = _ids("mem-repo-2")["lib/gen/x.py"]["id"]
    m = c.post("/api/v1/triage/memories", headers=H, json={"finding_id": fid, "scope": "rule_path", "reason": "generated code"}).json()
    assert m["status"] == "suggested" and m["match"]["path_prefix"] == "lib/gen/"
    c.delete(f"/api/v1/triage/memories/{m['id']}", headers=H)


def test_ai_verify_endpoints(monkeypatch):
    _upload([_f(30, "src/ai.py", "high")], repo="mem-repo-3")
    fid = _ids("mem-repo-3")["src/ai.py"]["id"]
    monkeypatch.setenv("MYELIN_AI_PROVIDER", "none")
    r = c.post(f"/api/v1/ai/verify/{fid}", headers=H).json()
    assert r["source"] == "built-in" and r["built_in"]["verdict"] and r["review"] is None
    assert c.post("/api/v1/ai/verify", headers=H, json={}).status_code == 409
    monkeypatch.setenv("MYELIN_AI_PROVIDER", "local")
    monkeypatch.setenv("MYELIN_AI_ENDPOINT", "http://models.internal:8000/v1")
    monkeypatch.setattr(ai, "_llm", lambda system, user, max_tokens=0: json.dumps(
        {"verdict": "true_positive", "confidence": 0.8, "reasoning": "user input reaches the call", "exploit_scenario": "x"}))
    r = c.post("/api/v1/ai/verify", headers=H, json={"ids": [fid]}).json()
    assert r["reviewed"] == 1 and r["results"][0]["model"] == "true_positive"
    f = c.get(f"/api/findings/{fid}", headers=H).json()
    assert f["assessment"]["ai_review"]["verdict"] == "true_positive"
    assert ai.status()["configured"] is True

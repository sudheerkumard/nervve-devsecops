# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Built-in finding verification and the optional model review."""
import json

from myelin_engine import ai_verify, verify


def test_proven_and_false_positive_verdicts():
    live = verify.assess({"engine": "secrets", "file": "app/config.py", "validated": True, "high_confidence": True})
    assert live["verdict"] == "confirmed" and live["proven"] and live["checks"][0]["effect"] == "proves"
    fixture = verify.assess({"engine": "secrets", "file": "tests/fixtures/keys.py", "evidence": "your_api_key_here"})
    assert fixture["verdict"] == "likely_false_positive"
    called = verify.assess({"engine": "sca", "reachable": True, "kev": True, "reachability": {
        "level": "function", "source": "advisory data", "calls": [{"symbol": "Parse", "file": "a.go", "line": 3, "test": False}]}})
    assert called["verdict"] == "confirmed"
    unused = verify.assess({"engine": "sca", "reachable": False, "dependency_type": "dev",
                            "reachability": {"level": "function_not_called"}})
    assert unused["verdict"] == "likely_false_positive"
    flow = verify.assess({"engine": "sast", "file": "src/api.py", "dataflow": True})
    assert flow["verdict"] == "likely" and any("traced" in c["check"] for c in flow["checks"])
    assert verify.summary([{"verification": live}, {"verification": fixture}])["confirmed"] == 1


def test_model_review_parse_prompt_and_run(tmp_path, monkeypatch):
    (tmp_path / "api.py").write_text("\n".join(f"line{i}" for i in range(1, 40)) + "\n")
    f = {"engine": "sast", "file": "api.py", "line": 20, "rule_id": "NM-SAST-001", "severity": "high",
         "evidence": "token sk-abcdefghijklmnopqrstuv", "verification": verify.assess({"engine": "sast", "file": "api.py"})}
    code = ai_verify.code_window(str(tmp_path), f)
    assert "   20> line20" in code and "line8" in code and "line33" not in code
    p = ai_verify.prompt(f, code)
    assert "[redacted]" in p and "sk-abc" not in p
    assert ai_verify.code_window(str(tmp_path), {**f, "file": "../../etc/passwd"}) is None
    assert ai_verify.parse('x {"verdict": "maybe"}') is None
    seen = {}

    def fake(system, user, **kw):
        seen["user"] = user
        return json.dumps({"verdict": "false_positive", "confidence": 1.4, "reasoning": "input is a constant (line 20)"})
    monkeypatch.setenv("MYELIN_AI_PROVIDER", "local")
    monkeypatch.setattr(ai_verify, "call", fake)
    r = ai_verify.run([f], str(tmp_path), limit=5)
    assert r["reviewed"] == 1 and f["ai_review"]["verdict"] == "false_positive" and f["ai_review"]["confidence"] == 1.0
    assert "line20" in seen["user"]
    monkeypatch.setenv("MYELIN_AI_PROVIDER", "none")
    assert ai_verify.run([f], str(tmp_path))["reviewed"] == 0


def test_scan_annotates_every_finding(tmp_path):
    from myelin_engine import orchestrator
    (tmp_path / "app.py").write_text("import os\nos.system(input())\nAWS='AKIA" + "IOSFODNN7EXAMPLQ'\n")
    res = orchestrator.scan(str(tmp_path), repo="t", engines=["sast", "secrets"], use_external=False)
    real = [f for f in res["findings"] if f["engine"] != "meta"]
    assert real and all("verification" in f and 0 < f["confidence"] < 1 for f in real)
    assert sum(res["verification"].values()) == len(real)

import os
import subprocess
import sys

from myelin_engine import orchestrator

APP = os.path.join(os.path.dirname(__file__), "..", "..", "demo", "vulnerable-app")


def test_scan_invokes_progress_callback():
    phases = []
    orchestrator.scan(APP, engines=["sast", "secrets"], use_external=False,
                      progress=lambda ph, **kw: phases.append((ph, kw)))
    names = [p for p, _ in phases]
    assert "inventory" in names
    assert "analyze" in names and "done" in names
    assert names[-1] == "done"                                  # 'done' is always last
    # the analyze events count up to the total and never exceed it
    analyze = [kw for p, kw in phases if p == "analyze"]
    assert analyze and analyze[-1]["done"] == analyze[-1]["total"]


def test_scan_without_callback_still_works():
    res = orchestrator.scan(APP, engines=["secrets"], use_external=False)   # progress=None path
    assert "findings" in res


def test_cli_quiet_prints_no_summary(tmp_path):
    out = tmp_path / "r.json"
    env = {**os.environ, "MYELIN_OFFLINE": "1", "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..")}
    r = subprocess.run([sys.executable, "-m", "myelin_engine.cli", "scan", APP,
                        "--builtin-only", "--quiet", "--no-progress", "--json", str(out), "--fail-on", "never"],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0
    assert r.stdout.strip() == ""                                # quiet: nothing on stdout
    assert out.exists()                                          # but the JSON is written

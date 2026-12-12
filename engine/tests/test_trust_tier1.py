# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Trust material: per-scan coverage, release proof, security contact, first-scan stopwatch."""
import argparse
import importlib.util
import json
import os
import re
from datetime import datetime, timezone

from myelin_engine import cli, coverage

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _proof():
    spec = importlib.util.spec_from_file_location("release_proof", os.path.join(ROOT, "scripts", "release", "proof.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _result(osv=True):
    cov = {"sast": {"status": "partial", "assessed": True, "examined": "10 files", "limitations": ["no data-flow pass"]},
           "iac": {"status": "not_assessed", "assessed": False, "reason": "no infrastructure-as-code files"},
           "secrets": {"status": "complete", "assessed": True, "examined": "40 files"}}
    return {"components": 3, "duration_s": 1.2, "tools": ["RAT Flea"], "coverage": cov,
            "intelligence": {"sources": ["OSV"] if osv else ["bundled advisory pack"], "errors": []},
            "decision": {"policy": "p", "decision": "warn", "blocking": 0},
            "findings": [
                {"engine": "sast", "severity": "high", "title": "SQL injection", "file": "a.py", "rule_id": "R1"},
                {"engine": "sast", "severity": "low", "title": "x", "file": "b.py", "rule_id": "R2", "status": "suppressed"},
                {"engine": "sca", "severity": "high", "title": "requests: bug", "rule_id": "CVE-2024-1", "vuln_id": "CVE-2024-1",
                 "package": "requests", "version": "2.0.0", "purl": "pkg:pypi/requests@2.0.0", "fixed_version": "2.1.0",
                 "aliases": []}]}


def test_coverage_brief_is_plain_and_complete():
    b = coverage.brief(_result()["coverage"])
    assert (b["complete"], b["partial"], b["not_assessed"]) == (1, 1, 1)
    labels = {r["domain"]: r for r in b["rows"]}
    assert labels["iac"]["reason"] == "no infrastructure-as-code files"
    assert labels["sast"]["notes"] == ["no data-flow pass"]
    types = {o["type"] for o in b["outside_scope"]}
    assert {"Fuzz testing", "Interactive testing (IAST) and RASP", "Smart contracts"} <= types


def test_trust_center_matches_what_the_matrix_says_is_not_covered():
    text = open(os.path.join(ROOT, "docs", "TRUST-CENTER.md"), encoding="utf-8").read().lower()
    for needle in ("fuzz", "iast", "on-device mobile", "manual penetration", "smart-contract"):
        assert needle in text
    gone = {t for t, s, *_ in coverage.TESTING_MATRIX if s == "not_covered"}
    assert {"Fuzz testing", "Smart contracts"} <= gone


def test_security_txt_is_well_formed_and_not_expiring_soon():
    path = os.path.join(ROOT, "docs", ".well-known", "security.txt")
    fields = dict(ln.split(": ", 1) for ln in open(path, encoding="utf-8").read().splitlines() if ln and not ln.startswith("#"))
    assert fields["Contact"].startswith("https://")
    expires = datetime.fromisoformat(fields["Expires"].replace("Z", "+00:00"))
    assert (expires - datetime.now(timezone.utc)).days > 30, "renew security.txt: it expires within 30 days"


def test_trust_pages_link_only_to_files_that_exist_and_are_in_the_nav():
    nav = open(os.path.join(ROOT, "mkdocs.yml"), encoding="utf-8").read()
    for page in ("TRUST-CENTER.md", "security/VERIFY-A-RELEASE.md"):
        assert page in nav
        base = os.path.dirname(os.path.join(ROOT, "docs", page))
        for target in re.findall(r"\]\((?!https?:|#)([^)#\s]+)", open(os.path.join(ROOT, "docs", page), encoding="utf-8").read()):
            assert os.path.exists(os.path.normpath(os.path.join(base, target))), f"{page} links to missing {target}"


def test_release_proof_files(tmp_path):
    proof = _proof()
    res = tmp_path / "r.json"
    res.write_text(json.dumps(_result()))
    out = tmp_path / "dist"
    argv = ["proof.py", "9.9.9", "--out", str(out), "--results", str(res), "--commit", "abc123", "--repository", "o/r"]
    import sys
    old, sys.argv = sys.argv, argv
    try:
        assert proof.main() == 0
    finally:
        sys.argv = old
    summary = json.loads((out / "self-scan-9.9.9.json").read_text())
    assert summary["findings"]["open"] == 2 and summary["findings"]["suppressed_with_evidence"] == 1
    assert summary["coverage"]["not_examined"] == 1 and summary["scan"]["advisories"]["osv_reached"]
    vex = json.loads((out / "openvex-9.9.9.json").read_text())
    assert vex["@context"].startswith("https://openvex.dev") and len(vex["statements"]) == 1
    page = (out / "RELEASE-PROOF-9.9.9.md").read_text()
    for needle in ("Release proof: RAT Flea DevSec 9.9.9", "Left out of the scan", "cosign verify-blob", "Not performed by any scan"):
        assert needle in page


def test_release_proof_refuses_to_understate_when_advisories_were_unreachable(tmp_path, capsys):
    proof = _proof()
    res = tmp_path / "r.json"
    res.write_text(json.dumps(_result(osv=False)))
    import sys
    old = sys.argv
    try:
        sys.argv = ["proof.py", "9.9.9", "--out", str(tmp_path / "d"), "--results", str(res)]
        assert proof.main() == 3
        sys.argv = ["proof.py", "9.9.9", "--out", str(tmp_path / "d"), "--results", str(res), "--allow-incomplete"]
        assert proof.main() == 0
    finally:
        sys.argv = old
    assert "could not be reached" in (tmp_path / "d" / "RELEASE-PROOF-9.9.9.md").read_text()


def test_unknown_severity_does_not_break_the_scan_summary(capsys):
    res = {"repo": "r", "duration_s": 1, "components": 1, "tools": ["t"], "coverage": {},
           "findings": [{"engine": "sca", "severity": "unknown", "priority": "P3", "mrs": 1, "title": "t", "file": "f"},
                        {"engine": "sca", "severity": "high", "priority": "P1", "mrs": 50, "title": "t2", "file": "f"}]}
    cli.print_report(res, {"decision": "pass", "policy": "p", "blocking": 0, "warnings": 0, "excepted": 0})
    assert "unkn:1" in capsys.readouterr().out


def test_quickstart_reports_time_and_writes_a_report(tmp_path, capsys):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("import os\nos.system(input())\n")
    out = tmp_path / "first.html"
    rc = cli.cmd_quickstart(argparse.Namespace(path=str(tmp_path / "app"), report=str(out), full=False))
    text = capsys.readouterr().out
    assert rc == 0 and out.exists() and "<html" in out.read_text()[:500].lower()
    assert re.search(r"First result in \d+ seconds", text) and "Quick mode used the bundled rules only" in text
    assert cli.cmd_quickstart(argparse.Namespace(path=str(tmp_path / "missing"), report=str(out), full=False)) == 2


def test_release_workflow_runs_the_proof_and_signs_it():
    import yaml
    wf = yaml.safe_load(open(os.path.join(ROOT, ".github", "workflows", "release.yml"), encoding="utf-8"))
    steps = " ".join(str(s) for s in wf["jobs"]["publish"]["steps"])
    assert "scripts/release/proof.py" in steps and "--type openvex" in steps and "attest-build-provenance" in steps

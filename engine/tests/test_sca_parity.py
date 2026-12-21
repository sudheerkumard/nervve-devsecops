import importlib.util
import json
import os

_p = os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "sca_parity.py")
_s = importlib.util.spec_from_file_location("sca_parity", _p)
parity = importlib.util.module_from_spec(_s)
_s.loader.exec_module(parity)


def _trivy(*vulns):
    return {"Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": i, "PkgName": n, "InstalledVersion": v, "Severity": s} for i, n, v, s in vulns]}]}


def test_parity_folds_aliases_and_lists_differences(tmp_path):
    ours = [{"engine": "sca", "package": "Django", "version": "3.2.0", "cve": "GHSA-aaaa", "aliases": ["CVE-2024-0001"], "severity": "high"},
            {"engine": "sca", "package": "flask", "version": "1.0", "cve": "CVE-2024-0002", "severity": "medium"}]
    (tmp_path / "t.json").write_text(json.dumps(_trivy(("CVE-2024-0001", "django", "3.2.0", "HIGH"), ("CVE-2024-0003", "requests", "2.0", "CRITICAL"))))
    r = parity.compare(ours, parity.load_theirs(tmp_path / "t.json"))
    assert (r["agreed"], r["only_ours"], r["only_theirs"]) == (1, 1, 1)
    assert r["only_theirs_by_severity"] == {"critical": 1} and r["recall_vs_theirs"] == 0.5


def test_parity_severity_floor(tmp_path):
    (tmp_path / "t.json").write_text(json.dumps(_trivy(("CVE-1", "a", "1", "LOW"))))
    r = parity.compare([], parity.load_theirs(tmp_path / "t.json"), "high")
    assert r["only_theirs"] == 0 and r["recall_vs_theirs"] is None


def test_summarize_adds_up_projects(tmp_path):
    for n, a, o, t in (("a", 3, 1, 1), ("b", 1, 0, 0)):
        (tmp_path / f"{n}.parity.json").write_text(json.dumps({"agreed": a, "only_ours": o, "only_theirs": t, "recall_vs_theirs": None}))
    out = parity.summarize(tmp_path)
    assert "| **All (2 projects)** | 4 | 1 | 1 | 0.8 |" in out

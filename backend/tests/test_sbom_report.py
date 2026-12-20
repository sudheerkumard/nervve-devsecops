import json

from myelin_engine import sbom_analysis, sbom_report_enterprise as R


def _rec():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "requests", "version": "2.19.0", "purl": "pkg:pypi/requests@2.19.0",
         "licenses": [{"license": {"id": "Apache-2.0"}}]}]}
    rec = sbom_analysis.analyse("pay<api>", [("a.cdx.json", json.dumps(doc).encode())], vulnerabilities=False)
    rec["vulnerabilities"] = [{"severity": "high", "package": "requests", "version": "2.19.0", "cve": "CVE-2018-18074",
                               "title": "t", "fixed_version": "2.20.0"}]
    rec["summary"]["vulnerabilities"] = 1
    rec["summary"]["vulnerability_severity"] = {"high": 1}
    return rec


def test_sbom_report_structure_and_escaping():
    h = R.render(_rec(), issuer="Acme", prepared_for="Customers", audience="external")
    for part in ("Document control", "Scope and method", "Limitations", "Raise requests to 2.20.0", "RAT Flea Cyber"):
        assert part in h
    assert "pay<api>" not in h and "pay&lt;api&gt;" in h
    assert "a.cdx.json" not in h                      # internal file names stay out of the external edition
    assert "<script" not in h.replace("onclick", "")


def test_sbom_report_internal_lists_files():
    assert "a.cdx.json" in R.render(_rec(), audience="internal")

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""SOC 2 / ISO 27001 readiness: control-by-control status and evidence, as a self-assessment (never a certification)."""
from myelin_engine import compliance_readiness as CR


def _f(engine, severity, cwe=None):
    return {"engine": engine, "severity": severity, "status": "open", "cwe": cwe, "id": f"{engine}-{severity}"}


def test_met_when_a_bearing_engine_ran_clean():
    # sast ran with only a low finding -> CC8.1 (soc2) and 8.28 (iso) are met
    r = CR.readiness([_f("sast", "low", "CWE-79")], engines_run={"sast", "sca", "secrets"})
    soc2 = {c["id"]: c for c in r["soc2"]["controls"]}
    assert soc2["CC8.1"]["status"] == "met"


def test_partial_when_open_critical_is_tagged():
    r = CR.readiness([_f("sca", "critical", "CWE-89")], engines_run={"sca"})
    soc2 = {c["id"]: c for c in r["soc2"]["controls"]}
    assert soc2["CC7.1"]["status"] == "partial" and soc2["CC7.1"]["evidence_findings"]


def test_gap_when_no_bearing_engine_ran():
    r = CR.readiness([], engines_run=set())
    iso = {c["id"]: c for c in r["iso"]["controls"]}
    assert iso["8.8"]["status"] == "gap"            # no SCA/SAST/IaC run -> no evidence


def test_platform_controls_are_never_silently_met():
    r = CR.readiness([], engines_run=set())
    soc2 = {c["id"]: c for c in r["soc2"]["controls"]}
    assert soc2["CC6.1"]["status"] == "platform"    # provided, but operating evidence still required


def test_score_and_disclaimer():
    pack = CR.evidence_pack([_f("sast", "low"), _f("sca", "low"), _f("iac", "low"), _f("secrets", "low")],
                            engines_run={"sast", "sca", "iac", "secrets", "cicd", "dast"})
    assert "not a certification" in pack["disclaimer"]
    for fw in ("soc2", "iso"):
        s = pack["frameworks"][fw]
        assert 0 <= s["score"] <= 100 and s["counts"]["met"] >= 1

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Every repository scan keeps a plain-language record of what it examined and what it did not."""
from app import repo_sources


def test_scan_summary_carries_coverage():
    res = {"findings": [{"engine": "sast", "severity": "high"}], "components": 2, "duration_s": 1, "engines": ["sast"],
           "coverage": {"sast": {"status": "partial", "assessed": True, "examined": "3 files", "limitations": ["no data flow"]},
                        "iac": {"status": "not_assessed", "assessed": False, "reason": "no infrastructure-as-code files"}}}
    s = repo_sources._summary(res, {"decision": "warn"})
    cov = s["coverage"]
    assert cov["partial"] == 1 and cov["not_assessed"] == 1
    assert {r["domain"]: r["reason"] for r in cov["rows"]}["iac"] == "no infrastructure-as-code files"
    assert any("Fuzz" in o["type"] for o in cov["outside_scope"])

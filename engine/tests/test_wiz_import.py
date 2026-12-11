# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Wiz issues and vulnerability findings become cloud-posture and runtime findings."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from myelin_engine import importers  # noqa: E402

ISSUES = {"data": {"issues": {"nodes": [
    {"id": "i-1", "severity": "CRITICAL", "status": "OPEN", "type": "TOXIC_COMBINATION", "createdAt": "2026-12-10T08:00:00Z",
     "sourceRule": {"id": "r-9", "name": "Publicly exposed VM with a critical vulnerability and admin permissions",
                    "resolutionRecommendation": "Remove the public IP or restrict the security group"},
     "entitySnapshot": {"id": "e-1", "providerId": "/subscriptions/s1/virtualMachines/web01", "type": "VIRTUAL_MACHINE", "name": "web01",
                        "cloudPlatform": "Azure", "subscriptionExternalId": "s1", "region": "japaneast", "hasPublicExposure": True}},
    {"id": "i-2", "severity": "HIGH", "status": "OPEN", "type": "THREAT_DETECTION", "sourceRule": {"id": "c-1", "name": "Suspicious process"},
     "entitySnapshot": {"providerId": "web02", "type": "VIRTUAL_MACHINE", "name": "web02", "cloudPlatform": "Azure"}},
    {"id": "i-3", "severity": "LOW", "status": "RESOLVED", "sourceRule": {"id": "r-1", "name": "Done"}, "entitySnapshot": {"name": "x"}}]}}}
VULNS = [{"id": "v-1", "name": "CVE-2025-1234", "severity": "HIGH", "status": "OPEN", "detailedName": "log4j-core", "version": "2.14.1",
          "fixedVersion": "2.17.1", "hasExploit": True, "hasCisaKevExploit": True, "score": 9.8,
          "vulnerableAsset": {"id": "a-1", "name": "iis-app01", "type": "VIRTUAL_MACHINE", "cloudPlatform": "Azure", "subscriptionExternalId": "s1"}}]


def test_issues_are_posture_threats_are_runtime_and_resolved_are_skipped():
    fmt, found = importers.parse(json.dumps(ISSUES), "azure:s1", "wiz.json")
    assert fmt == "wiz" and [f["title"][:20] for f in found] == ["Publicly exposed VM ", "Suspicious process"]
    a, b = found
    assert a["engine"] == "cspm" and a["severity"] == "critical" and a["exposure"] == "external" and a["account"] == "s1"
    assert a["resource"]["name"] == "web01" and "security group" in a["remediation"] and a["source_tool"] == "wiz" and a["imported"]
    assert b["engine"] == "runtime" and b["severity"] == "high"


def test_vulnerability_findings_carry_cve_package_fix_and_kev():
    fmt, found = importers.parse(json.dumps(VULNS), "azure:s1", "vulns.json")
    assert fmt == "wiz" and len(found) == 1
    v = found[0]
    assert v["cve"] == "CVE-2025-1234" and v["package"] == "log4j-core" and v["fixed_version"] == "2.17.1" and v["kev"] and v["cvss"] == 9.8
    assert v["resource"]["name"] == "iis-app01" and "Upgrade to 2.17.1" in v["remediation"]

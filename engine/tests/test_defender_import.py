# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Microsoft Defender for Cloud alerts and recommendations become runtime and cloud-posture findings."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from myelin_engine import importers  # noqa: E402

SUB = "11111111-2222-3333-4444-555555555555"
VM = f"/subscriptions/{SUB}/resourceGroups/prod/providers/Microsoft.Compute/virtualMachines/web01"
APP = f"/subscriptions/{SUB}/resourceGroups/prod/providers/Microsoft.Web/sites/shop-api"
ALERTS = {"value": [
    {"name": "a1", "properties": {"alertType": "VM_SuspiciousScheduledTask", "alertDisplayName": "Suspicious scheduled task created", "severity": "High",
                                 "status": "Active", "intent": "Persistence, Execution", "description": "schtasks created a task from a temp folder",
                                 "remediationSteps": ["Isolate the VM", "Rotate local admin credentials"], "compromisedEntity": "web01",
                                 "resourceIdentifiers": [{"type": "AzureResource", "azureResourceId": VM}], "startTimeUtc": "2026-12-10T08:00:00Z"}},
    {"name": "a2", "properties": {"alertType": "AppServices_WebShell", "alertDisplayName": "Web shell detected", "severity": "High", "status": "Active",
                                 "resourceIdentifiers": [{"azureResourceId": APP}]}},
    {"name": "a3", "properties": {"alertType": "VM_X", "alertDisplayName": "Closed already", "severity": "Low", "status": "Dismissed"}}]}
ASSESS = {"value": [
    {"name": "k-1", "properties": {"displayName": "Windows Defender exploit guard should be enabled", "status": {"code": "Unhealthy"},
                                  "resourceDetails": {"Id": VM}, "metadata": {"severity": "Medium", "description": "Exploit guard is off",
                                                                              "remediationDescription": "Enable exploit protection"}}},
    {"name": "k-2", "properties": {"displayName": "Fine", "status": {"code": "Healthy"}, "resourceDetails": {"Id": VM}, "metadata": {"severity": "High"}}}]}


def test_alerts_become_runtime_findings_and_closed_ones_are_skipped():
    fmt, found = importers.parse(json.dumps(ALERTS), f"azure:{SUB}", "alerts.json")
    assert fmt == "defender" and [f["title"] for f in found] == ["Suspicious scheduled task created", "Web shell detected"]
    a = found[0]
    assert a["engine"] == "runtime" and a["severity"] == "high" and a["account"] == SUB and a["file"] == VM
    assert a["resource"] == {"id": VM, "type": "microsoft.compute/virtualmachines", "name": "web01"}
    assert a["tactics"] == ["Persistence", "Execution"] and "Isolate the VM" in a["remediation"] and a["imported"] and a["source_tool"] == "defender-for-cloud"
    assert found[1]["resource"]["type"] == "microsoft.web/sites"


def test_unhealthy_recommendations_become_posture_findings():
    fmt, found = importers.parse(json.dumps(ASSESS), "azure:prod")
    assert fmt == "defender" and len(found) == 1
    f = found[0]
    assert f["engine"] == "cspm" and f["severity"] == "medium" and f["rule_id"] == "DFC-k-1" and f["remediation"] == "Enable exploit protection"


def test_az_cli_output_without_the_properties_wrapper_is_read_too():
    flat = [{"name": "a9", "alertType": "SQL_BruteForce", "alertDisplayName": "Brute force on SQL", "severity": "Medium", "status": "Active",
             "compromisedEntity": "sql01"}]
    fmt, found = importers.parse(json.dumps(flat), "azure:prod", "az-alerts.json")
    assert fmt == "defender" and found[0]["resource"]["name"] == "sql01" and found[0]["severity"] == "medium"

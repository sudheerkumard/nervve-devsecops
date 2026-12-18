# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Native SIEM forwarding: Azure Monitor DCR, Splunk HEC and generic webhook."""
import json
import os
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app import main, siem  # noqa: E402

c = TestClient(main.app)
H = {"X-API-Key": "nm_demo_9f2c41e7b8"}


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    t = main.DEMO.tenant()
    saved = dict(t.get("settings") or {})
    t["settings"] = {k: v for k, v in saved.items() if k != "siem"}
    siem._MEM_SECRETS.clear()
    yield
    t["settings"] = saved
    siem._MEM_SECRETS.clear()


def test_azure_monitor_dcr_and_splunk_and_webhook(monkeypatch):
    calls = []

    def fake(req: httpx.Request):
        body = json.loads(req.content) if req.headers.get("content-type", "").startswith("application/json") else {}
        calls.append((req.method, str(req.url), dict(req.headers), body))
        if "login.microsoftonline.com" in str(req.url):
            assert b"client_secret=az-secret" in req.content and b"monitor.azure.com" in req.content
            return httpx.Response(200, json={"access_token": "az-token"})
        if "monitor.azure.com" in str(req.url):
            assert req.headers["authorization"] == "Bearer az-token"
            assert isinstance(body, list) and body[0]["Event"] == "siem.test"
            return httpx.Response(204)
        if "splunk.example.com" in str(req.url):
            assert req.headers["authorization"] == "Splunk hec-token"
            assert body["event"]["Source"] == "rat-flea-devsec"
            return httpx.Response(200, json={"text": "Success", "code": 0})
        if "siem.example.com" in str(req.url):
            assert req.headers["x-api-key"] == "hook-secret"
            assert body["source"] == "rat-flea-devsec" and body["events"][0]["Event"] == "siem.test"
            return httpx.Response(202)
        return httpx.Response(404)

    monkeypatch.setattr(siem, "TRANSPORT", httpx.MockTransport(fake))
    r = c.put("/api/v1/siem", headers=H, json={"enabled": True, "targets": [
        {"kind": "azure_monitor", "name": "Sentinel", "tenant_id": "tenant-1", "client_id": "client-1",
         "dcr_endpoint": "https://dcr-east.monitor.azure.com", "dcr_immutable_id": "dcr-1234567890", "stream_name": "Custom-RatFleaAudit_CL",
         "secret": "az-secret"},
        {"kind": "splunk", "name": "Splunk", "url": "https://splunk.example.com/services/collector/event", "secret": "hec-token"},
        {"kind": "webhook", "name": "Collector", "url": "https://siem.example.com/events", "header": "X-API-Key", "secret": "hook-secret"}]})
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["enabled"] is True and len(view["targets"]) == 3
    assert all(t["has_secret"] for t in view["targets"]) and "az-secret" not in r.text and "hec-token" not in r.text
    res = c.post("/api/v1/siem/test", headers=H).json()
    assert res["sent"] == 3 and res["errors"] == [], res
    assert len([x for x in calls if "monitor.azure.com" in x[1]]) == 1
    assert len([x for x in calls if "splunk.example.com" in x[1]]) == 1
    assert len([x for x in calls if "siem.example.com" in x[1]]) == 1


def test_siem_validation_and_push_off(monkeypatch):
    assert c.post("/api/v1/siem/push", headers=H).status_code == 400
    bad = c.put("/api/v1/siem", headers=H, json={"enabled": True, "targets": [
        {"kind": "azure_monitor", "name": "x", "tenant_id": "t", "client_id": "c", "dcr_endpoint": "http://insecure",
         "dcr_immutable_id": "dcr-1", "secret": "s"}]})
    assert bad.status_code == 400
    bad2 = c.put("/api/v1/siem", headers=H, json={"enabled": True, "targets": [
        {"kind": "webhook", "name": "x", "url": "https://siem.example.com/e", "secret_ref": "env://MYELIN_SESSION_SECRET"}]})
    assert bad2.status_code == 400
    assert c.put("/api/v1/siem", headers=H, json={"enabled": True, "targets": [
        {"kind": "webhook", "name": "x", "url": "https://siem.example.com/e"}]}).status_code == 200

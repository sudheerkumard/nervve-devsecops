# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Wiz connector: OAuth token, read-only GraphQL queries and finding mapping (no network)."""
import json
import os
import sys
import uuid

import httpx
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.connectors.base import ConnectorError  # noqa: E402
from app.connectors.wiz import WizConnector  # noqa: E402

TENANT = uuid.uuid4()


def handler(seen):
    def h(req: httpx.Request):
        body = json.loads(req.content) if req.headers.get("content-type", "").startswith("application/json") else {}
        seen.append((req.method, str(req.url), body))
        if req.url.path.endswith("/oauth/token"):
            assert b"grant_type=client_credentials" in req.content and b"audience=wiz-api" in req.content
            return httpx.Response(200, json={"access_token": "wiz-token"})
        if req.url.path == "/graphql":
            assert req.headers["authorization"] == "Bearer wiz-token"
            q = json.loads(req.content)["query"]
            if "__typename" in q:
                return httpx.Response(200, json={"data": {"__typename": "Query"}})
            if "issuesV2" in q:
                return httpx.Response(200, json={"data": {"issuesV2": {"nodes": [{
                    "id": "iss-1", "type": "TOXIC_COMBINATION", "severity": "HIGH", "status": "OPEN",
                    "title": "Public bucket with sensitive data", "description": "Fix it", "createdAt": "2026-01-01T00:00:00Z",
                    "entitySnapshot": {"id": "ent-1", "name": "prod-bucket", "type": "BUCKET", "cloudPlatform": "AWS",
                                       "region": "ap-south-1", "subscriptionExternalId": "sub-1"},
                    "sourceRule": {"id": "rule-1", "name": "Bucket rule"}}], "pageInfo": {"hasNextPage": False, "endCursor": None}}}})
            if "vulnerabilityFindings" in q:
                return httpx.Response(200, json={"data": {"vulnerabilityFindings": {"nodes": [{
                    "id": "vuln-1", "name": "CVE-2024-0001", "CVEDescription": "Example vulnerability", "CVSSSeverity": "CRITICAL",
                    "score": 9.8, "severity": "CRITICAL", "status": "OPEN", "hasCisaKevExploit": True, "hasExploit": True,
                    "portalUrl": "https://app.wiz.io/vuln/1", "firstDetectedAt": "2026-01-01T00:00:00Z",
                    "lastDetectedAt": "2026-01-02T00:00:00Z", "remediation": "Upgrade", "detailedName": "openssl",
                    "version": "1.0", "fixedVersion": "1.1", "vulnerableAsset": {"id": "asset-1", "name": "vm-1", "type": "VM", "region": "ap-south-1"}}],
                    "pageInfo": {"hasNextPage": False, "endCursor": None}}}})
        return httpx.Response(404)
    return h


def test_wiz_connector_maps_issues_and_vulnerabilities():
    seen = []
    c = WizConnector({"api_url": "https://api.us1.app.wiz.io/graphql"}, f"vault://secret/myelin/tenants/{TENANT}/wiz",
                     http=httpx.Client(transport=httpx.MockTransport(handler(seen))),
                     resolve=lambda _: json.dumps({"client_id": "cid", "client_secret": "csecret"}))
    assert c.test() == {"ok": True}
    res = c.sync()
    by_engine = {f["engine"]: f for f in res.findings}
    assert by_engine["cloud"]["rule_id"] == "WIZ-rule-1" and by_engine["cloud"]["severity"] == "high"
    assert by_engine["cloud"]["repo"] == "wiz:sub-1" and by_engine["cloud"]["source"] == "wiz"
    v = by_engine["sca"]
    assert v["cve"] == "CVE-2024-0001" and v["kev"] is True and v["fixed_version"] == "1.1" and v["package"] == "openssl"
    assert res.assets and all(a["id"] for a in res.assets)
    assert all(m == "POST" for m, _, _ in seen)          # token + read-only GraphQL queries only


def test_wiz_requires_https_and_credentials():
    with pytest.raises(ConnectorError, match="HTTPS"):
        WizConnector({"api_url": "http://api.us1.app.wiz.io/graphql"}, "vault://x", resolve=lambda _: "{}").sync()
    c = WizConnector({"api_url": "https://api.us1.app.wiz.io/graphql"}, "vault://x", resolve=lambda _: "{}")
    with pytest.raises(ConnectorError, match="client_id"):
        c.test()

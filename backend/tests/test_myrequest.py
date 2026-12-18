# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""myRequest preset: create, read back, resolve and reopen through the generic REST adapter."""
import json
import os
import sys

import httpx
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app import itsm  # noqa: E402


class Fake:
    def __init__(self):
        self.calls = []

    def __call__(self, req: httpx.Request):
        body = json.loads(req.content) if req.content else None
        self.calls.append((req.method, req.url.path, body))
        if req.method == "POST" and req.url.path == "/api/requests":
            return httpx.Response(201, json={"id": "REQ-9", "url": "https://myrequest.acme.com/requests/REQ-9"})
        if req.method == "GET" and req.url.path == "/api/requests/REQ-9":
            return httpx.Response(200, json={"id": "REQ-9", "status": "In Review", "assignee": "Priya"})
        if req.method == "PATCH" and req.url.path == "/api/requests/REQ-9":
            return httpx.Response(200, json={"id": "REQ-9"})
        return httpx.Response(404)


def test_myrequest_preset_defaults_and_round_trip(monkeypatch):
    monkeypatch.setenv("MYELIN_ITSM_ALLOW_PRIVATE", "1")
    integ = itsm.new_integration({"kind": "myrequest", "name": "myRequest", "config": {"base_url": "https://myrequest.acme.com"}}, "me")
    assert integ["kind"] == "myrequest"
    assert integ["config"]["create_path"] == "/api/requests"
    assert integ["config"]["get_path"] == "/api/requests/{key}"
    assert integ["config"]["resolve_body"] == {"status": "Resolved"}
    fake = Fake()
    cl = itsm.Client(integ, "Authorization: Bearer token", transport=httpx.MockTransport(fake))
    t = cl.create({"id": "NM-1", "repo": "shop", "engine": "sast", "severity": "high", "priority": "P1", "title": "SQL injection"}, {}, "")
    assert t["key"] == "REQ-9" and t["url"].endswith("/requests/REQ-9")
    remote = cl.fetch(t)
    assert remote["state"] == "In Review" and remote["assignee"] == "Priya" and remote["done"] is False
    assert cl.update(t, "fixed", resolve=True) is True
    assert fake.calls[-1][2] == {"comment": "fixed", "status": "Resolved"}
    assert cl.reopen(t, "still present") is True
    assert fake.calls[-1][2] == {"comment": "still present", "status": "Open"}
    assert fake.calls[0][0] == "POST" and fake.calls[0][1] == "/api/requests"


def test_myrequest_requires_https_and_accepts_custom_paths():
    with pytest.raises(itsm.ItsmError):
        itsm.new_integration({"kind": "myrequest", "config": {"base_url": "http://myrequest.acme.com"}}, "me")
    integ = itsm.new_integration({"kind": "myrequest", "config": {
        "base_url": "https://myrequest.acme.com", "create_path": "/v2/requests", "get_path": "/v2/requests/{key}",
        "update_path": "/v2/requests/{key}", "key_field": "data.id", "state_field": "data.state"}}, "me")
    assert integ["config"]["create_path"] == "/v2/requests" and integ["config"]["key_field"] == "data.id"

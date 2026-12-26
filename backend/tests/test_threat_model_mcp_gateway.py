# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The platform MCP gateway offers the threat model as a read-only tool (Claude, Copilot, Cursor, local LLMs)."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.enterprise import mcp_gateway as G  # noqa: E402


def test_threat_model_is_a_registered_read_tool():
    assert "threat_model" in G.TOOLS
    title, desc, schema, read_only, build, post = G.TOOLS["threat_model"]
    assert read_only is True                                   # never changes data
    assert schema["required"] == ["repo"] and "ai" in schema["properties"]


def test_threat_model_builds_the_right_request():
    _, _, _, _, build, _ = G.TOOLS["threat_model"]
    method, path, params, body = build({"repo": "payments-web", "ai": True})
    assert method == "GET" and path == "/api/v1/threat-model"
    assert params["repo"] == "payments-web" and params["ai"] == "true" and body is None
    # ai defaults off and is omitted from the query
    _, _, params2, _ = build({"repo": "payments-web"})
    assert "ai" not in params2

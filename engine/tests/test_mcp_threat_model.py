# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The local MCP server exposes the grounded threat model to AI coding assistants."""
import os

from myelin_engine import mcp_server

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
APP = os.path.join(ROOT, "demo", "vulnerable-app")


def test_threat_model_listed_as_a_tool():
    assert any(t["name"] == "threat_model" for t in mcp_server.TOOLS)


def test_threat_model_call_returns_a_grounded_model(monkeypatch):
    monkeypatch.setenv("MYELIN_MCP_ROOTS", ROOT)
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    out = mcp_server.call("threat_model", {"path": APP})
    assert out["grounded"] and out["components"] and out["threats"]
    ids = {c["id"] for c in out["components"]}
    assert all(t["component"] in ids and t["evidence"] for t in out["threats"])   # grounded
    assert out["summary"]["by_stride"]


def test_threat_model_rejects_a_path_outside_the_roots(monkeypatch):
    monkeypatch.setenv("MYELIN_MCP_ROOTS", APP)
    import pytest
    with pytest.raises(ValueError):
        mcp_server.call("threat_model", {"path": "/etc"})


def test_threat_model_ai_option_is_safe_without_a_provider(monkeypatch):
    monkeypatch.setenv("MYELIN_MCP_ROOTS", ROOT)
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    monkeypatch.delenv("MYELIN_AI_PROVIDER", raising=False)
    out = mcp_server.call("threat_model", {"path": APP, "ai": True})      # no local model configured
    assert out["grounded"] and out["threats"]
    assert out["enrichment"]["provider"] == "none" and out["enrichment"].get("added", 0) == 0

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Rules added in the 2026-12-21 engine update: the long GitHub App installation token, Vercel tokens, MCP servers with
request authentication switched off, one more coding-agent command line, and December 2026 malicious PyPI releases.
Every rule has a positive and a negative case. Token values are built at run time so this file holds no literal key."""
import json
import os

import pytest

from myelin_engine import ai_security, secrets, supply_chain


def _write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def _ids(fs, rid):
    return [f for f in fs if f["rule_id"] == rid]


# ------------------------------------------------------------------------------------------ NM-SEC-002
def test_sec_002_long_github_app_installation_token(tmp_path):
    token = "gh" + "s_" + "15368_" + "eyJ" + "hbGciOiJFUzI1NiJ9" + "." + "eyJpc3Mi-_" * 6 + "." + "Zk3-pQ_8" * 6
    (tmp_path / "debug.log").write_text("remote: https://x-access-token:" + token + "@github.com/o/r\n")
    f = _ids(secrets.scan_path(str(tmp_path), "r"), "NM-SEC-002")
    assert len(f) == 1 and f[0]["severity"] == "critical" and token not in json.dumps(f)


def test_sec_002_still_finds_the_short_token_and_ignores_lookalikes(tmp_path):
    (tmp_path / "a.env").write_text("GH=" + "gh" + "s_" + "a1B2c3D4e5F6" * 3 + "\n")
    (tmp_path / "b.txt").write_text("the format is gh" + "s_<app id>_<JWT>; gh" + "s_15368_notajwt.part.part is not a token\n")
    assert [f["file"] for f in _ids(secrets.scan_path(str(tmp_path), "r"), "NM-SEC-002")] == ["a.env"]


# ------------------------------------------------------------------------------------------ NM-SEC-062
@pytest.mark.parametrize("prefix,body", [("vc" + "p_", "a1B2c3D4" * 7), ("vc" + "a_", "Q7mV2kP9" * 7), ("vc" + "k_", "Zx81mNq4" * 4)])
def test_sec_062_vercel_tokens(tmp_path, prefix, body):
    (tmp_path / "deploy.env").write_text("DEPLOY_CREDENTIAL=" + prefix + body + "\n")
    assert len(_ids(secrets.scan_path(str(tmp_path), "r"), "NM-SEC-062")) == 1


def test_sec_062_ignores_short_values_and_identifiers(tmp_path):
    (tmp_path / "notes.py").write_text("vc" + "p_" + "short1 = 1\nx = 'vc" + "r_" + "a1B2" * 5 + "'\nvc" + "i_status_register_value = 2\n")
    assert not _ids(secrets.scan_path(str(tmp_path), "r"), "NM-SEC-062")


# ------------------------------------------------------------------------------------------ NM-AI-036
def test_ai_036_mcp_request_authentication_switched_off(tmp_path):
    root = str(tmp_path)
    _write(root, "deploy/mcp-compose.yml", "services:\n  ci-tools:\n    environment:\n      - REQUIRE_REQUEST_TOKEN=false\n")
    _write(root, "k8s/tools.yaml", "containers:\n  - name: mcp\n    env:\n      - name: REQUIRE_REQUEST_TOKEN\n        value: \"false\"\n")
    _write(root, "scripts/inspect.sh", "#!/bin/sh\nDANGEROUSLY_OMIT_AUTH=true npx @modelcontextprotocol/inspector@0.16.2\n")
    _write(root, ".mcp.json", json.dumps({"mcpServers": {"ci": {"command": "node", "args": ["server.js"],
                                                                "env": {"MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS": "true"}}}}, indent=1))
    f = _ids(ai_security.scan(root, "r"), "NM-AI-036")
    assert sorted((x["file"], x["line"]) for x in f) == [(".mcp.json", 9), ("deploy/mcp-compose.yml", 4), ("k8s/tools.yaml", 4),
                                                         ("scripts/inspect.sh", 2)], f
    assert all(x["severity"] == "high" and x["cwe"] == "CWE-306" and x["owasp_agentic"] == "ASI03" for x in f)


def test_ai_036_not_reported_when_on_commented_or_unrelated(tmp_path):
    root = str(tmp_path)
    _write(root, "deploy/mcp-compose.yml", "services:\n  ci-tools:\n    environment:\n      - REQUIRE_REQUEST_TOKEN=true\n"
                                           "      # - REQUIRE_REQUEST_TOKEN=false\n")
    _write(root, "scripts/run.sh", "DANGEROUSLY_OMIT_AUTH=false npx @modelcontextprotocol/inspector@0.16.2\n")
    _write(root, "web/app.env", "REQUIRE_REQUEST_TOKEN=false\n")                 # nothing here is about MCP
    assert not _ids(ai_security.scan(root, "r"), "NM-AI-036")


# ------------------------------------------------------------------------------------------ NM-AI-031 / NM-AI-032
WF = "on:\n  %s:\n    types: [opened]\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - run: %s\n"


def test_ai_031_and_032_agent_with_deny_list_but_no_approvals(tmp_path):
    root = str(tmp_path)
    cmd = "grok -p \"Triage the new issue\" --always-approve --deny 'Bash(curl *)'"
    _write(root, ".github/workflows/triage.yml", WF % ("issues", cmd))
    _write(root, "scripts/agent.sh", cmd + "\n")
    fs = ai_security.scan(root, "r")
    ci, local = _ids(fs, "NM-AI-031"), _ids(fs, "NM-AI-032")
    assert len(ci) == 1 and ci[0]["severity"] == "critical" and ci[0]["line"] == 8
    assert len(local) == 1 and "deny list" in local[0]["remediation"]


def test_ai_031_and_032_not_reported_for_trusted_trigger_or_approvals_on(tmp_path):
    root = str(tmp_path)
    _write(root, ".github/workflows/nightly.yml", "on:\n  workflow_dispatch: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                                                  "      - run: grok -p \"Summarise the changelog\"\n")
    _write(root, "scripts/agent.sh", "grok -p \"Summarise the changelog\"\nother-tool --always-approve\n")
    fs = ai_security.scan(root, "r")
    assert not _ids(fs, "NM-AI-031") and not _ids(fs, "NM-AI-032"), fs


# ------------------------------------------------------------------------------------------ NM-SUP-001 / NM-SUP-010
def test_indicator_pack_covers_december_2026_pypi_releases(tmp_path):
    comps = [{"ecosystem": "pypi", "name": n, "version": v, "file": "requirements.txt"}
             for n, v in (("asyn-scan", "1.4.2"), ("asyn-scan", "1.3.0"), ("eth_wallet_utils", "1.0.1"), ("web3-wallet-utils", "1.0.0"),
                          ("eth-account", "0.13.7"))]
    mal = [f for f in supply_chain.scan("/nonexistent", "r", comps, online=False) if f["rule_id"] == "NM-SUP-001"]
    assert sorted((f["package"], f["version"]) for f in mal) == [("asyn-scan", "1.4.2"), ("eth_wallet_utils", "1.0.1"),
                                                                 ("web3-wallet-utils", "1.0.0")]
    root = str(tmp_path)
    _write(root, "tools/px.py", "URL = 'https://" + "b1t" + "wallet.org/px'\n")
    _write(root, "tools/ok.py", "URL = 'https://bitwallet.example/px'\n")
    hits = [f["file"] for f in supply_chain.scan(root, "r", [], online=False) if f["rule_id"] == "NM-SUP-010"]
    assert hits == ["tools/px.py"], hits

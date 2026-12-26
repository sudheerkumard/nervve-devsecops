# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Grounded repo-to-threat-model: components, flows and threats are derived from real scan evidence; the optional
model enrichment is dropped if it is not grounded in a real component."""
import json

from myelin_engine import threat_model as TM

FINDINGS = [
    {"id": "F1", "engine": "sast", "severity": "high", "cwe": "CWE-89", "title": "SQL injection", "file": "app/db.py"},
    {"id": "F2", "engine": "sast", "severity": "critical", "cwe": "CWE-78", "title": "Command injection", "file": "app/run.py"},
    {"id": "F3", "engine": "secrets", "severity": "high", "cwe": "CWE-798", "title": "Hard-coded AWS key", "file": "app/config.py"},
    {"id": "F4", "engine": "sast", "severity": "low", "cwe": "CWE-778", "title": "Missing security logging", "file": "app/log.py"},
    {"id": "F5", "engine": "sca", "severity": "critical", "cwe": "CWE-94", "package": "lodash", "title": "Prototype pollution RCE"},
    {"id": "F6", "engine": "iac", "severity": "medium", "cwe": "CWE-732", "title": "Public storage bucket", "file": "infra/main.tf"},
    {"id": "F7", "engine": "sast", "severity": "high", "owasp_llm": "LLM01: Prompt injection", "title": "Prompt injection", "file": "ai/agent.py"},
]
INV = {"files": 50, "languages": {"python": 40}, "data": ["schema.sql"], "iac": ["infra/main.tf"],
       "ai": ["ai/agent.py"], "pipelines": [".github/workflows/ci.yml"]}


def _model():
    return TM.build(None, FINDINGS, inventory=INV, repo="shop")


def test_components_are_grounded_in_evidence():
    m = _model()
    ids = {c["id"] for c in m["components"]}
    assert ids == {"application", "data_store", "cloud_infra", "ai_component", "dependencies", "ci_cd",
                   "external_actor", "developer"}
    # a component only exists because the scan found evidence for it
    data = next(c for c in m["components"] if c["id"] == "data_store")
    assert data["evidence"]["artifacts"] == ["schema.sql"]


def test_no_component_without_evidence():
    # no data store in the inventory and no dependency findings -> neither component is invented
    m = TM.build(None, [{"id": "X", "engine": "sast", "severity": "low", "cwe": "CWE-79", "title": "XSS", "file": "a.js"}],
                 inventory={"languages": {"javascript": 3}}, repo="r")
    ids = {c["id"] for c in m["components"]}
    assert "data_store" not in ids and "dependencies" not in ids and "cloud_infra" not in ids
    assert "application" in ids


def test_every_threat_cites_a_real_component_and_evidence():
    m = _model()
    ids = {c["id"] for c in m["components"]}
    assert m["threats"]
    for t in m["threats"]:
        assert t["component"] in ids                       # grounded to a real component
        assert t["evidence"]                               # and carries evidence (finding ids or a real flow)
        assert t["stride"] in TM.STRIDE


def test_stride_mapping_matches_the_weakness():
    assert TM._stride_of({"cwe": "CWE-89"}) == "T"         # SQL injection -> Tampering
    assert TM._stride_of({"cwe": "CWE-78"}) == "E"         # command injection -> Elevation
    assert TM._stride_of({"cwe": "CWE-798", "engine": "secrets"}) == "I"   # secret -> Information disclosure
    assert TM._stride_of({"cwe": "CWE-778"}) == "R"        # missing logging -> Repudiation
    assert TM._stride_of({"cwe": "CWE-400"}) == "D"        # resource exhaustion -> DoS
    assert TM._stride_of({"owasp_llm": "LLM01: Prompt injection"}) == "T"
    # the SQL-injection finding lands on the application as a Tampering threat
    m = _model()
    app_t = [t for t in m["threats"] if t["component"] == "application" and "F1" in (t["evidence"].get("findings") or [])]
    assert app_t and app_t[0]["category"] == "Tampering"
    # the dependency RCE lands on the dependencies component as Elevation
    dep_t = [t for t in m["threats"] if t["component"] == "dependencies"]
    assert dep_t and any(t["category"] == "Elevation of privilege" for t in dep_t)


def test_structural_threats_cover_trust_boundaries():
    m = _model()
    # an Internet-edge flow yields a structural spoofing threat on the application even without a matching finding
    structural = [t for t in m["threats"] if t["kind"] == "structural"]
    assert any(t["component"] == "application" and t["stride"] == "S" for t in structural)
    assert "Internet edge" in m["trust_boundaries"] and "Model-provider boundary" in m["trust_boundaries"]


def test_markdown_render_has_the_sections():
    md = TM.render_markdown(_model())
    assert "# Threat model" in md and "## STRIDE summary" in md and "## Threats" in md
    assert "Tampering" in md


def test_enrichment_drops_ungrounded_model_threats():
    m = _model()
    reply = json.dumps({"threats": [
        {"component": "application", "stride": "I", "title": "Verbose errors leak internals", "mitigation": "hide stack traces"},
        {"component": "payments-service", "stride": "T", "title": "made-up component"},      # not a real component -> dropped
        {"component": "application", "stride": "Z", "title": "bad stride letter"},            # invalid STRIDE -> dropped
    ]})
    out = TM.enrich(m, call=lambda system, user, **kw: reply)
    assert out["enrichment"]["added"] == 1 and out["enrichment"]["dropped_ungrounded"] == 2
    added = [t for t in out["threats"] if t["source"] == "model"]
    assert len(added) == 1 and added[0]["component"] == "application" and added[0]["stride"] == "I"


def test_enrichment_without_a_provider_adds_nothing(monkeypatch):
    monkeypatch.delenv("MYELIN_AI_PROVIDER", raising=False)
    out = TM.enrich(_model())
    assert out["enrichment"]["provider"] == "none" and out["enrichment"].get("added", 0) == 0

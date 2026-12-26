# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# not derived from any third-party threat-modelling tool or rule set.
"""Grounded repo-to-threat-model.

A STRIDE threat model built from what the scan actually found in the repository — the inventory (code, data stores,
IaC, CI/CD, AI/LLM code), the dependency graph and the findings — never from a generic template. Every component, data
flow and threat points back at real evidence: a file, a finding id or a flow between two components that exist. Two
layers:

  * deterministic (always runs, air-gapped): components and data flows from the inventory; one STRIDE threat per group
    of real findings, plus the structural threats a reviewer would raise for each trust-boundary crossing;
  * optional model enrichment (MYELIN_AI_PROVIDER): a model may add threats and write clearer scenarios/mitigations,
    but anything it returns that does not cite a component we actually found is dropped — the model cannot invent
    components or ungrounded threats.

Nothing here changes a finding, a gate or a deployment; a threat model is advisory evidence for a reviewer.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

# STRIDE categories
STRIDE = {
    "S": ("Spoofing", "authenticity"),
    "T": ("Tampering", "integrity"),
    "R": ("Repudiation", "non-repudiation"),
    "I": ("Information disclosure", "confidentiality"),
    "D": ("Denial of service", "availability"),
    "E": ("Elevation of privilege", "authorization"),
}

# CWE number -> STRIDE letter (the dominant category for the weakness)
_CWE_STRIDE = {
    79: "T", 89: "T", 91: "T", 564: "T", 643: "T", 1336: "E", 94: "E", 95: "E", 78: "E", 77: "E", 917: "E",
    502: "E", 611: "I", 776: "D", 74: "T", 1333: "D", 400: "D", 770: "D", 789: "D", 920: "D",
    287: "S", 306: "S", 862: "E", 863: "E", 285: "E", 639: "E", 266: "E", 269: "E", 250: "E", 732: "E", 284: "E",
    352: "S", 384: "S", 613: "S", 798: "I", 259: "I", 321: "I",
    200: "I", 201: "I", 209: "I", 532: "I", 312: "I", 319: "I", 522: "I", 359: "I", 918: "I",
    295: "I", 326: "I", 327: "I", 916: "I", 347: "T", 345: "T", 353: "T", 354: "T",
    778: "R", 117: "R", 223: "R",
}
# OWASP LLM 2025 -> STRIDE
_LLM_STRIDE = {"LLM01": "T", "LLM02": "I", "LLM05": "E", "LLM06": "I", "LLM07": "I", "LLM08": "E", "LLM10": "D"}

_CWE_RE = re.compile(r"(\d+)")


def _cwe_num(f: dict):
    c = f.get("cwe")
    if isinstance(c, (list, tuple)):
        c = c[0] if c else None
    m = _CWE_RE.search(str(c)) if c else None
    return int(m.group(1)) if m else None


def _stride_of(f: dict) -> str:
    """The STRIDE category a finding belongs to, from its CWE, then its OWASP-LLM class, then its engine."""
    n = _cwe_num(f)
    if n in _CWE_STRIDE:
        return _CWE_STRIDE[n]
    llm = f.get("owasp_llm")
    if llm:
        key = str(llm).split(":")[0].split()[0].upper()[:5]
        if key in _LLM_STRIDE:
            return _LLM_STRIDE[key]
    eng = f.get("engine")
    return {"secrets": "I", "iac": "E", "sca": "T", "dast": "T", "container": "E", "cloud": "E", "runtime": "E"}.get(eng, "T")


# component kinds, in the order they are introduced into flows
APP, DATA, CLOUD, AI, DEPS, PIPELINE, EXTERNAL, DEV = (
    "application", "data_store", "cloud_infra", "ai_component", "dependencies", "ci_cd", "external_actor", "developer")


def _component_of(f: dict) -> str:
    if f.get("owasp_llm"):
        return AI
    if f.get("owasp_cicd"):
        return PIPELINE
    eng = f.get("engine")
    return {"sca": DEPS, "iac": CLOUD, "cloud": CLOUD, "container": CLOUD,
            "dast": APP, "runtime": APP, "sast": APP, "secrets": APP}.get(eng, APP)


def _iso(dt=None):
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build(root: str | None, findings: list[dict], inventory: dict | None = None, repo: str = "") -> dict:
    """Build the deterministic, grounded threat model. ``findings`` is a scan's findings; ``inventory`` is
    coverage.inventory(root) (computed here if not supplied and root is given)."""
    findings = [f for f in (findings or []) if f.get("engine") not in ("meta", "license", "eol")]
    if inventory is None and root:
        try:
            from . import coverage
            inventory = coverage.inventory(root)
        except Exception:  # noqa: BLE001
            inventory = {}
    inv = inventory or {}

    # ---- components: only those the repository actually has evidence for ----
    by_comp: dict[str, list[dict]] = {}
    for f in findings:
        by_comp.setdefault(_component_of(f), []).append(f)
    langs = inv.get("languages") or {}
    comps: dict[str, dict] = {}

    def add(cid, name, kind, evidence):
        comps[cid] = {"id": cid, "name": name, "kind": kind, "evidence": evidence,
                      "findings": [f["id"] for f in by_comp.get(cid, []) if f.get("id")][:200]}

    has_app = bool(langs) or APP in by_comp
    if has_app:
        top = sorted(langs, key=lambda x: -langs[x])[:3]
        add(APP, "Application / service code", "process",
            {"languages": top, "files": inv.get("files"), "findings": len(by_comp.get(APP, []))})
    if (inv.get("data") or DATA in by_comp):
        add(DATA, "Data store", "store", {"artifacts": (inv.get("data") or [])[:15], "count": len(inv.get("data") or [])})
    if (inv.get("iac") or CLOUD in by_comp):
        add(CLOUD, "Cloud / infrastructure", "infrastructure",
            {"iac_files": (inv.get("iac") or [])[:15], "count": len(inv.get("iac") or [])})
    if (inv.get("ai") or AI in by_comp):
        add(AI, "AI / LLM component", "process", {"ai_files": (inv.get("ai") or [])[:15], "count": len(inv.get("ai") or [])})
    if DEPS in by_comp:
        pkgs = sorted({f.get("package") for f in by_comp[DEPS] if f.get("package")})[:15]
        add(DEPS, "Third-party dependencies", "library", {"packages": pkgs, "findings": len(by_comp[DEPS])})
    if (inv.get("pipelines") or PIPELINE in by_comp):
        add(PIPELINE, "CI/CD pipeline", "process", {"pipeline_files": (inv.get("pipelines") or [])[:15]})
    if has_app:
        add(EXTERNAL, "External actors / Internet", "external_entity", {"note": "untrusted callers of the application"})
        add(DEV, "Developers", "external_entity", {"note": "authors who push code and configuration"})

    # ---- data flows: only between components that exist ----
    flows = []

    def flow(src, dst, label, boundary):
        if src in comps and dst in comps:
            flows.append({"from": src, "to": dst, "label": label, "crosses_boundary": boundary})

    flow(EXTERNAL, APP, "requests / API calls", "Internet edge")
    flow(APP, DATA, "reads / writes data", "Data trust zone")
    flow(APP, AI, "prompts / completions", "Model-provider boundary")
    flow(APP, DEPS, "calls library code", "Supply-chain boundary")
    flow(DEV, PIPELINE, "pushes code", "CI/CD boundary")
    flow(PIPELINE, CLOUD, "deploys artifacts", "CI/CD boundary")
    flow(PIPELINE, DEPS, "resolves dependencies", "Supply-chain boundary")

    boundaries = sorted({f["crosses_boundary"] for f in flows})

    # ---- threats: evidence-grounded (from findings) then structural (from boundary crossings) ----
    threats: list[dict] = []
    tid = [0]

    def emit(stride, component, title, desc, severity, mitigation, evidence, kind):
        tid[0] += 1
        threats.append({"id": f"TM-{tid[0]:03d}", "stride": stride, "category": STRIDE[stride][0],
                        "property": STRIDE[stride][1], "component": component, "title": title, "description": desc,
                        "severity": severity, "mitigation": mitigation, "evidence": evidence, "kind": kind, "source": "built-in"})

    _SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    # group findings by (component, stride, cwe) -> one grounded threat each
    groups: dict[tuple, list[dict]] = {}
    for f in findings:
        groups.setdefault((_component_of(f), _stride_of(f), _cwe_num(f)), []).append(f)
    for (comp, stride, cwe), fs in sorted(groups.items(), key=lambda kv: min(_SEV.get(x.get("severity"), 5) for x in kv[1])):
        if comp not in comps:
            comps_fallback = APP if APP in comps else next(iter(comps), None)
            if comps_fallback is None:
                continue
            comp = comps_fallback
        worst = min(fs, key=lambda x: _SEV.get(x.get("severity"), 5))
        label = f"CWE-{cwe}" if cwe else (worst.get("owasp_llm") or worst.get("engine") or "")
        files = sorted({f.get("file") for f in fs if f.get("file")})[:5]
        emit(stride, comp, f"{STRIDE[stride][0]} via {worst.get('title') or label}",
             f"{len(fs)} finding(s) in {comps[comp]['name']} map to {STRIDE[stride][0].lower()} "
             f"({STRIDE[stride][1]}). Example: {worst.get('title') or label}.",
             worst.get("severity") or "medium", worst.get("remediation") or _DEFAULT_CONTROL.get(stride, ""),
             {"findings": [f["id"] for f in fs if f.get("id")][:25], "files": files, "cwe": f"CWE-{cwe}" if cwe else None},
             "evidence")

    # structural threats: what a reviewer raises for each real boundary-crossing flow, even with no finding yet
    for fl in flows:
        if not fl["crosses_boundary"]:
            continue
        for stride, title, control in _STRUCTURAL.get((fl["from"], fl["to"]), []):
            # skip if an evidence threat already covers this component+stride (avoid duplicating a proven risk)
            if any(t["kind"] == "evidence" and t["component"] == fl["to"] and t["stride"] == stride for t in threats):
                continue
            emit(stride, fl["to"], title,
                 f"Potential {STRIDE[stride][0].lower()} on the {comps[fl['to']]['name']} across the "
                 f"{fl['crosses_boundary']} ({comps[fl['from']]['name']} → {comps[fl['to']]['name']}).",
                 "info", control, {"flow": f"{fl['from']}->{fl['to']}", "boundary": fl["crosses_boundary"]}, "structural")

    return {"repo": repo, "generated_at": _iso(), "grounded": True,
            "components": list(comps.values()), "data_flows": flows, "trust_boundaries": boundaries,
            "threats": threats, "summary": summarize(threats, comps)}


_DEFAULT_CONTROL = {
    "S": "Authenticate every request; use strong session management and anti-CSRF tokens.",
    "T": "Validate and encode all untrusted input; use parameterised queries and verify artifact integrity.",
    "R": "Log security-relevant actions with the actor and keep tamper-evident, time-synced audit records.",
    "I": "Encrypt data in transit and at rest; never return secrets or stack traces; apply least-privilege access.",
    "D": "Apply rate limits, timeouts and resource quotas; reject oversized or expensive requests early.",
    "E": "Enforce authorization on every action; run with least privilege; avoid executing untrusted input.",
}

# structural STRIDE threats per (source, destination) flow across a trust boundary
_STRUCTURAL = {
    (EXTERNAL, APP): [("S", "Unauthenticated or spoofed requests reach the application",
                       "Require authentication on every entry point; verify tokens and origins."),
                      ("T", "Untrusted input tampers with application logic",
                       "Validate and encode all input at the boundary; use parameterised queries."),
                      ("D", "The application is exhausted by request floods",
                       "Apply rate limits, timeouts and payload-size limits at the edge.")],
    (APP, DATA): [("I", "Sensitive data is disclosed from the data store",
                   "Encrypt at rest and in transit; restrict the application's database account to least privilege."),
                  ("T", "Stored data is tampered with",
                   "Enforce integrity constraints and parameterised writes; audit data changes.")],
    (APP, AI): [("T", "Prompt injection manipulates the model's behaviour",
                 "Treat model input/output as untrusted; constrain tools and system prompts; validate outputs."),
                ("I", "Sensitive data leaves to the model provider",
                 "Redact secrets and PII before sending; prefer an in-network model for regulated data."),
                ("E", "Excessive model agency triggers privileged actions",
                 "Gate model-initiated actions behind human approval and least-privilege tool scopes.")],
    (APP, DEPS): [("T", "A compromised or vulnerable dependency executes in the application",
                   "Pin and verify dependencies; scan continuously; maintain an SBOM.")],
    (DEV, PIPELINE): [("S", "A pushed change is attributed to the wrong author",
                       "Require signed commits and authenticated, reviewed changes.")],
    (PIPELINE, CLOUD): [("E", "The pipeline deploys with excessive privilege",
                         "Scope deploy credentials to least privilege; require the release gate before deploy."),
                        ("T", "An unverified artifact is deployed",
                         "Verify artifact signatures and the release manifest before deployment.")],
    (PIPELINE, DEPS): [("T", "A malicious dependency is pulled during the build",
                        "Resolve from a trusted registry with integrity checks; verify lockfiles.")],
}


def summarize(threats: list[dict], comps) -> dict:
    by_stride = {STRIDE[k][0]: 0 for k in STRIDE}
    by_sev: dict[str, int] = {}
    for t in threats:
        by_stride[t["category"]] += 1
        by_sev[t["severity"]] = by_sev.get(t["severity"], 0) + 1
    return {"components": len(comps), "threats": len(threats),
            "evidence_threats": sum(1 for t in threats if t["kind"] == "evidence"),
            "structural_threats": sum(1 for t in threats if t["kind"] == "structural"),
            "by_stride": by_stride, "by_severity": by_sev}


# --------------------------------------------------------------------------- optional model enrichment (grounded)
_ENRICH_SYSTEM = (
    "You are a threat-modelling reviewer. You are given the components, data flows and existing threats of a system, "
    "all derived from a real code scan. Propose up to {n} ADDITIONAL STRIDE threats a careful reviewer would raise. "
    "Hard rule: every threat MUST name a 'component' that is exactly one of the given component ids, and must be a "
    "realistic risk for that component — do not invent components, technologies or data flows that are not listed. "
    "Reply as JSON: {\"threats\":[{\"component\":\"<id>\",\"stride\":\"S|T|R|I|D|E\",\"title\":\"...\","
    "\"description\":\"...\",\"mitigation\":\"...\"}]}"
)


def enrich(model: dict, limit: int = 12, call=None) -> dict:
    """Ask the configured model for additional threats, then DROP anything that does not cite a real component or a
    valid STRIDE letter. The grounding guard is what keeps the model from inventing threats."""
    try:
        from . import ai_verify
    except Exception:  # noqa: BLE001
        model.setdefault("enrichment", {"provider": "none"})
        return model
    caller = call or ai_verify.call
    if (os.environ.get("MYELIN_AI_PROVIDER") or "none").lower() == "none" and call is None:
        model["enrichment"] = {"provider": "none", "added": 0, "note": "MYELIN_AI_PROVIDER is not set"}
        return model

    ids = {c["id"] for c in model["components"]}
    compact = {"components": [{"id": c["id"], "name": c["name"], "kind": c["kind"]} for c in model["components"]],
               "data_flows": [{"from": f["from"], "to": f["to"], "label": f["label"]} for f in model["data_flows"]],
               "existing_threats": [{"component": t["component"], "stride": t["stride"], "title": t["title"]} for t in model["threats"]]}
    import json as _json
    out = _json_loads(caller(_ENRICH_SYSTEM.replace("{n}", str(limit)), _json.dumps(compact)))
    added, dropped = [], 0
    for raw in ((out or {}).get("threats") or [])[:limit * 2]:
        comp = str((raw or {}).get("component") or "")
        stride = str((raw or {}).get("stride") or "").strip().upper()[:1]
        if comp not in ids or stride not in STRIDE:          # grounding guard
            dropped += 1
            continue
        model["threats"].append({"id": f"TM-AI-{len(added) + 1:03d}", "stride": stride, "category": STRIDE[stride][0],
                                 "property": STRIDE[stride][1], "component": comp,
                                 "title": str(raw.get("title") or "")[:200],
                                 "description": str(raw.get("description") or "")[:800],
                                 "severity": "info", "mitigation": str(raw.get("mitigation") or _DEFAULT_CONTROL.get(stride, ""))[:500],
                                 "evidence": {"component": comp}, "kind": "model", "source": "model"})
        added.append(comp)
    model["enrichment"] = {"provider": (os.environ.get("MYELIN_AI_PROVIDER") or "call").lower(),
                           "added": len(added), "dropped_ungrounded": dropped}
    model["summary"] = summarize(model["threats"], model["components"])
    return model


def _json_loads(text):
    if not text:
        return None
    import json as _json
    m = re.search(r"\{.*\}", text, re.S)
    try:
        return _json.loads(m.group(0)) if m else None
    except ValueError:
        return None


# --------------------------------------------------------------------------- rendering
def render_markdown(model: dict) -> str:
    s = model["summary"]
    out = [f"# Threat model — {model.get('repo') or 'repository'}",
           f"\n_Generated {model['generated_at']} · grounded in the repository scan · "
           f"{s['components']} components, {s['threats']} threats "
           f"({s['evidence_threats']} evidence-based, {s['structural_threats']} structural)._\n",
           "## STRIDE summary\n", "| Category | Threats |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in s["by_stride"].items()]
    out.append("\n## Components\n")
    for c in model["components"]:
        ev = ", ".join(f"{k}: {v}" for k, v in c["evidence"].items() if v and k != "note")
        out.append(f"- **{c['name']}** (`{c['id']}`, {c['kind']}) — {ev or c['evidence'].get('note', '')}"
                   + (f" · {len(c['findings'])} finding(s)" if c.get("findings") else ""))
    out.append("\n## Data flows & trust boundaries\n")
    for f in model["data_flows"]:
        b = f" — crosses **{f['crosses_boundary']}**" if f["crosses_boundary"] else ""
        out.append(f"- {f['from']} → {f['to']} ({f['label']}){b}")
    out.append("\n## Threats\n")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for t in sorted(model["threats"], key=lambda x: (order.get(x["severity"], 5), x["kind"] != "evidence")):
        tag = {"evidence": "evidence", "structural": "structural", "model": "model-suggested"}.get(t["kind"], t["kind"])
        out.append(f"### {t['id']} · {t['category']} — {t['title']}")
        out.append(f"*Component:* {t['component']} · *Severity:* {t['severity']} · *Basis:* {tag}  ")
        out.append(f"{t['description']}  ")
        ev = t.get("evidence") or {}
        if ev.get("findings"):
            out.append(f"*Evidence:* {', '.join(ev['findings'][:8])}" + (f" in {', '.join(ev.get('files', []))}" if ev.get("files") else "") + "  ")
        elif ev.get("flow"):
            out.append(f"*Evidence:* flow {ev['flow']} across {ev.get('boundary', '')}  ")
        out.append(f"*Mitigation:* {t['mitigation']}\n")
    return "\n".join(out)

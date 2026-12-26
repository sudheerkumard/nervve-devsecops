# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# not derived from any third-party compliance product.
"""SOC 2 / ISO 27001 readiness.

Beyond tagging each finding to a control, this scores how *ready* the organisation is against the SOC 2 Trust Services
Criteria and ISO/IEC 27001:2022 Annex A controls the platform bears on, and assembles the evidence for each. It is a
**readiness self-assessment, not a certification** — only an accredited auditor certifies, and controls the platform
cannot verify (policies, HR, physical security, and the customer's own operation of a provided control) are reported
as needing attestation, never as met.

Each control gets one of:
  met           a bearing engine ran and no open critical/high finding is tagged to it — the control is exercised and clean
  partial       a bearing engine ran, but open critical/high findings are tagged to it — gaps remain
  gap           no bearing engine has run — there is no evidence for this control yet
  platform      the platform provides the control (RBAC, MFA, TLS, the hash-chained audit log, monitoring); operating
                evidence is still required for certification
  attestation   the control needs the customer's own evidence (policy, process, physical) that scanning cannot produce
"""
from __future__ import annotations

from . import frameworks as FW

# How each SOC 2 / ISO control the platform touches is evidenced.
# scan: proven by an engine + its findings · platform: the product provides it · attest: needs the customer's evidence
CLASS = {
    "soc2": {
        "CC6.1": ("platform", "Logical access is enforced by role-based access control and MFA."),
        "CC6.3": ("platform", "Access is granted, changed and removed by role; SCIM deprovisioning in Enterprise."),
        "CC6.6": ("platform", "Boundary protection: tenant isolation (row-level security), authenticated APIs."),
        "CC6.7": ("platform", "Data in transit is protected by TLS."),
        "CC7.1": ("scan", "New vulnerabilities and configuration drift are detected by continuous scanning."),
        "CC7.2": ("platform", "System components are monitored for anomalies (runtime detections, audit)."),
        "CC7.3": ("platform", "Security events are evaluated and recorded in the hash-chained audit log."),
        "CC8.1": ("scan", "Changes are authorised, tested and approved through the release gate and change control."),
        "CC3.2": ("scan", "Risks are identified and analysed from scan findings and attack paths."),
        "CC9.2": ("scan", "Vendor / open-source risk is assessed through SCA and the SBOM."),
    },
    "iso": {
        "5.15": ("platform", "Access control by role."),
        "5.17": ("scan", "Authentication information: secrets scanning flags committed credentials."),
        "5.18": ("platform", "Access rights are provisioned and reviewed by role."),
        "5.32": ("scan", "Intellectual property: licence policy over the SBOM."),
        "8.2": ("platform", "Privileged access is restricted and role-scoped."),
        "8.3": ("platform", "Information access restriction by role and tenant isolation."),
        "8.8": ("scan", "Technical vulnerabilities are managed by continuous SCA, SAST, IaC and container scanning."),
        "8.9": ("scan", "Configuration is managed and checked against benchmarks (IaC, cloud posture)."),
        "8.12": ("scan", "Data-leakage prevention: secrets detection in code and pipelines."),
        "8.15": ("platform", "Logging: a hash-chained, tamper-evident audit log."),
        "8.16": ("platform", "Monitoring activities: runtime detections and audit review."),
        "8.20": ("scan", "Network security is checked through cloud and Kubernetes posture."),
        "8.24": ("scan", "Use of cryptography: weak-crypto and TLS checks (SAST, CBOM)."),
        "8.25": ("scan", "Secure development life cycle: pipeline posture and release gates."),
        "8.28": ("scan", "Secure coding: SAST across first-party code."),
        "8.32": ("scan", "Change management: the release gate with approvals and change control."),
    },
}
_SEV_OPEN = ("critical", "high")


def _bearing_engines(fw: str, control: str) -> list[str]:
    return [eng for eng, m in FW.BY_ENGINE.items() if control in (m.get(fw) or [])]


def readiness(findings: list[dict], engines_run=None) -> dict:
    """Readiness per framework. ``engines_run`` is the set of engines the tenant has run; if omitted it is taken from
    the engines that produced findings."""
    open_f = [f for f in (findings or []) if f.get("status", "open") == "open"]
    if engines_run is None:
        engines_run = {f.get("engine") for f in (findings or [])}
    engines_run = set(engines_run)
    # findings tagged to each (framework, control)
    tagged: dict = {}
    for f in open_f:
        t = FW.tags(f)
        for fw in ("soc2", "iso"):
            for c in t.get(fw) or []:
                tagged.setdefault((fw, c), []).append(f)

    out = {}
    for fw in ("soc2", "iso"):
        name, ver, catalogue = FW.FRAMEWORKS[fw]
        controls = []
        for cid, title in catalogue.items():
            klass, how = CLASS.get(fw, {}).get(cid, ("attest", "Requires your own evidence."))
            ev = tagged.get((fw, cid), [])
            open_bad = [f for f in ev if f.get("severity") in _SEV_OPEN]
            if klass == "scan":
                bearing = _bearing_engines(fw, cid)
                ran = bool(set(bearing) & engines_run)
                if not ran:
                    status, detail = "gap", f"no scanning has run for this control yet (engines: {', '.join(bearing) or '—'})"
                elif open_bad:
                    status, detail = "partial", f"{len(open_bad)} open critical/high finding(s) tagged to this control"
                else:
                    status, detail = "met", f"{how} No open critical/high findings."
            elif klass == "platform":
                status, detail = "platform", how + " Operating evidence is still required for certification."
                if open_bad:
                    status, detail = "partial", f"{how} {len(open_bad)} open critical/high finding(s) to resolve."
            else:
                status, detail = "attestation", how
            controls.append({"id": cid, "title": title, "class": klass, "status": status, "detail": detail,
                             "evidence_findings": [f.get("id") for f in ev][:20]})
        out[fw] = {"framework": name, "version": ver, "controls": controls, **_score(controls)}
    return out


def _score(controls: list[dict]) -> dict:
    counts = {"met": 0, "partial": 0, "gap": 0, "platform": 0, "attestation": 0}
    for c in controls:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    assessable = len(controls) - counts["attestation"]
    ready = counts["met"] + counts["platform"] + 0.5 * counts["partial"]
    score = round(100 * ready / assessable) if assessable else 0
    return {"score": score, "counts": counts, "assessable": assessable, "attestation": counts["attestation"]}


def evidence_pack(findings: list[dict], engines_run=None) -> dict:
    """A readiness report for both frameworks: per control, the status, the evidence held and what is still needed."""
    r = readiness(findings, engines_run)
    return {"generated_at": _now(), "disclaimer": "Readiness self-assessment, not a certification. Controls marked "
            "'attestation' or 'platform' need your own operating evidence; an accredited auditor certifies.",
            "frameworks": r}


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

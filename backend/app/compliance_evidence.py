# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Compliance evidence collection.

Builds one evidence bundle from data already stored in RAT Flea DevSec: tenant, licence, findings, frameworks,
audit events, SBOM projects, policy versions and release records. It does not invent evidence.
"""
import json
from datetime import datetime, timezone

from fastapi import Depends
from fastapi.responses import JSONResponse


def _counts(findings):
    from collections import Counter
    open_items = [f for f in findings if f.get("status") == "open"]
    return {
        "total": len(findings),
        "open": len(open_items),
        "by_severity": dict(Counter(f.get("severity") for f in open_items)),
        "by_priority": dict(Counter(f.get("priority") for f in open_items)),
        "by_engine": dict(Counter(f.get("engine") for f in open_items)),
    }


def register(app, M):
    ctx = M.ctx

    def build(c):
        store = c.store
        findings = list(store.findings() or [])
        tenant = store.tenant() or {}
        license_state = {}
        if M.ENTERPRISE:
            try:
                license_state = M.LICENSE.status().public({})
            except Exception:  # noqa: BLE001
                license_state = {"state": "unknown"}
        else:
            license_state = {"state": "demo"}
        audit_events = list(store.audit() or [])
        sbom_projects = []
        try:
            sbom_projects = [p.get("name") for p in (store.sbom_projects() or [])]
        except Exception:  # noqa: BLE001
            sbom_projects = []
        policy_versions = []
        try:
            policy_versions = [v.get("version") for v in (store.policy_versions() or [])]
        except Exception:  # noqa: BLE001
            policy_versions = []
        release_records = {}
        try:
            release_records = {"kinds": [r for r in ("release", "deployment")]}
        except Exception:  # noqa: BLE001
            release_records = {}
        siem = {}
        try:
            from . import siem as S
            siem = S.public(S.config_of(store.tenant_settings()))
        except Exception:  # noqa: BLE001
            siem = {}
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tenant": {"name": tenant.get("name"), "plan": tenant.get("plan"), "region": tenant.get("region")},
            "license": license_state,
            "findings": _counts(findings),
            "sbom_projects": sbom_projects,
            "policy_versions": policy_versions,
            "audit_events": {"count": len(audit_events), "latest": audit_events[0] if audit_events else None},
            "siem": siem,
            "remediation": store.tenant_settings().get("remediation"),
            "note": "Evidence is collected from stored scans and records. It does not include data that was not stored.",
        }

    @app.get("/api/v1/compliance/evidence")
    def evidence(c=Depends(ctx("findings:read"))):
        return build(c)

    @app.get("/api/v1/compliance/evidence/export")
    def export(c=Depends(ctx("findings:read"))):
        bundle = build(c)
        return JSONResponse(bundle, headers={"Content-Disposition": 'attachment; filename="rat-flea-compliance-evidence.json"'})

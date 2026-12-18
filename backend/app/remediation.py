# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Remediation ownership, SLA targets and escalation records.

The finding keeps its technical state in the store. Ownership, due dates and escalation history live in tenant
settings so they survive re-scans and work in both editions without a schema change.
"""
import json
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field

DEFAULT_SLA_DAYS = {"P0": 2, "P1": 7, "P2": 30, "P3": 90}
KEY = "remediation"


class AssignmentIn(BaseModel):
    owner: str = Field(min_length=1, max_length=200)
    due_date: str | None = Field(default=None, max_length=40)
    priority: str | None = Field(default=None, pattern="^(P0|P1|P2|P3)$")
    notes: str | None = Field(default=None, max_length=1000)


class EscalationIn(BaseModel):
    level: str = Field(min_length=1, max_length=80)
    to: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=5, max_length=1000)


def _now():
    return datetime.now(timezone.utc)


def _parse(v):
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d
    except (TypeError, ValueError):
        return None


def config_of(settings):
    c = (settings or {}).get(KEY) or {}
    return {
        "assignments": dict(c.get("assignments") or {}),
        "escalations": list(c.get("escalations") or []),
        "default_sla_days": dict(c.get("default_sla_days") or DEFAULT_SLA_DAYS),
    }


def _save(store, actor, event, cfg):
    store.update_tenant_settings(KEY, cfg, actor, event)


def _due(f, assignment, cfg):
    if assignment and assignment.get("due_date"):
        d = _parse(assignment["due_date"])
        if d:
            return d
    sla = (assignment or {}).get("priority") or f.get("priority") or "P3"
    days = int((assignment or {}).get("sla_days") or cfg["default_sla_days"].get(sla, DEFAULT_SLA_DAYS.get(sla, 90)))
    first = _parse(f.get("first_seen")) or _parse(f.get("last_seen"))
    if first:
        return first + timedelta(days=days)
    return _now() + timedelta(days=days)


def register(app, M):
    ctx = M.ctx

    def _findings(store):
        return list(store.findings() or [])

    def _cfg(store):
        return config_of(store.tenant_settings())

    @app.get("/api/v1/remediation/assignments")
    def list_assignments(c=Depends(ctx("findings:read"))):
        cfg = _cfg(c.store)
        out = []
        for fid, a in cfg["assignments"].items():
            f = c.store.get_finding(fid)
            out.append({"finding_id": fid, "finding": f.get("title") if f else None, "repo": f.get("repo") if f else None,
                        "status": f.get("status") if f else None, **a})
        return {"assignments": out, "default_sla_days": cfg["default_sla_days"]}

    @app.put("/api/v1/remediation/assignments/{fid}")
    def assign(fid, body: AssignmentIn, c=Depends(ctx("findings:triage"))):
        f = c.store.get_finding(fid)
        if not f:
            raise HTTPException(404, "finding not found")
        cfg = _cfg(c.store)
        a = {"owner": body.owner.strip(), "due_date": body.due_date, "priority": body.priority or f.get("priority"),
             "notes": body.notes, "assigned_by": c.p.actor, "assigned_at": _now().isoformat()}
        cfg["assignments"][fid] = a
        _save(c.store, c.p.actor, "remediation.assigned", cfg)
        c.store.audit_event("remediation.assigned", c.p.actor, {"finding": fid, "owner": a["owner"], "due_date": a["due_date"]})
        return {"finding_id": fid, **a, "due": _due(f, a, cfg).isoformat()}

    @app.post("/api/v1/remediation/escalate/{fid}")
    def escalate(fid, body: EscalationIn, c=Depends(ctx("findings:triage"))):
        f = c.store.get_finding(fid)
        if not f:
            raise HTTPException(404, "finding not found")
        cfg = _cfg(c.store)
        rec = {"finding_id": fid, "level": body.level.strip(), "to": body.to.strip(), "reason": body.reason.strip(),
               "by": c.p.actor, "at": _now().isoformat()}
        cfg["escalations"].append(rec)
        cfg["escalations"] = cfg["escalations"][-500:]
        _save(c.store, c.p.actor, "remediation.escalated", cfg)
        c.store.audit_event("remediation.escalated", c.p.actor, {"finding": fid, "level": rec["level"], "to": rec["to"]})
        return rec

    @app.get("/api/v1/remediation/overdue")
    def overdue(c=Depends(ctx("findings:read"))):
        cfg = _cfg(c.store)
        now = _now()
        rows = []
        for f in _findings(c.store):
            if f.get("status") != "open":
                continue
            a = cfg["assignments"].get(f["id"])
            due = _due(f, a, cfg)
            if due < now:
                rows.append({"finding_id": f["id"], "title": f.get("title"), "repo": f.get("repo"),
                             "priority": f.get("priority"), "owner": (a or {}).get("owner"), "due": due.isoformat(),
                             "overdue_days": (now - due).days, "escalations": [e for e in cfg["escalations"] if e["finding_id"] == f["id"]]})
        rows.sort(key=lambda x: (-x["overdue_days"], x["priority"] or "P3"))
        return {"overdue": rows, "count": len(rows)}

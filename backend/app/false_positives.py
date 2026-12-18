# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""False-positive feedback and tuning.

A developer or security engineer can mark a finding as a false positive or a true positive. The feedback is stored
and, when approved as a memory, used to tune later scans. Nothing is silently suppressed without a recorded reason.
"""
from datetime import datetime, timezone

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

KEY = "false_positive_feedback"
VERDICTS = ("false_positive", "true_positive", "needs_review")


class FeedbackIn(BaseModel):
    finding_id: str = Field(min_length=1, max_length=80)
    verdict: str = Field(pattern="^(false_positive|true_positive|needs_review)$")
    reason: str = Field(min_length=5, max_length=1000)
    scope: str = Field(default="rule_path", pattern="^(rule|rule_repo|rule_path|rule_package)$")


def _now():
    return datetime.now(timezone.utc)


def _entries(settings):
    return list(((settings or {}).get(KEY) or {}).get("entries") or [])


def register(app, M):
    ctx = M.ctx

    @app.post("/api/v1/false-positives/feedback")
    def submit(body: FeedbackIn, c=Depends(ctx("findings:triage"))):
        f = c.store.get_finding(body.finding_id)
        if not f:
            raise HTTPException(404, "finding not found")
        rec = {
            "id": f"fp-{len(_entries(c.store.tenant_settings())) + 1}",
            "finding_id": body.finding_id,
            "rule_id": f.get("rule_id"),
            "repo": f.get("repo"),
            "file": f.get("file"),
            "verdict": body.verdict,
            "reason": body.reason.strip(),
            "scope": body.scope,
            "by": c.p.actor,
            "at": _now().isoformat(),
        }
        cfg = (c.store.tenant_settings().get(KEY) or {})
        cfg.setdefault("entries", []).append(rec)
        cfg["entries"] = cfg["entries"][-1000:]
        c.store.update_tenant_settings(KEY, cfg, c.p.actor, "false_positive.feedback")
        memory = None
        if body.verdict == "false_positive":
            try:
                from . import triage_memory as TM
                memory = TM.create(c.store, f, body.scope, body.reason.strip(), c.p.actor)
            except Exception:  # noqa: BLE001
                memory = None
        c.store.audit_event("false_positive.feedback", c.p.actor, {"finding": body.finding_id, "verdict": body.verdict})
        return {"feedback": rec, "memory": memory}

    @app.get("/api/v1/false-positives/feedback")
    def list_feedback(rule_id: str | None = None, repo: str | None = None, c=Depends(ctx("findings:read"))):
        rows = _entries(c.store.tenant_settings())
        if rule_id:
            rows = [r for r in rows if r.get("rule_id") == rule_id]
        if repo:
            rows = [r for r in rows if r.get("repo") == repo]
        return {"entries": rows, "count": len(rows)}

    @app.get("/api/v1/false-positives/summary")
    def summary(c=Depends(ctx("findings:read"))):
        rows = _entries(c.store.tenant_settings())
        counts = {v: sum(r.get("verdict") == v for r in rows) for v in VERDICTS}
        by_rule = {}
        for r in rows:
            by_rule.setdefault(r.get("rule_id"), {"false_positive": 0, "true_positive": 0, "needs_review": 0})
            by_rule[r["rule_id"]][r["verdict"]] += 1
        return {"counts": counts, "by_rule": by_rule, "total": len(rows)}

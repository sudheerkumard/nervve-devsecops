# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Developer-facing fix snippets and notifications.

RAT Flea DevSec already opens pull requests. This module prepares the same finding as text a developer can paste
or receive where they work: pull-request comments, merge-request notes, IDE quick fixes and chat messages.
"""
from datetime import datetime, timezone

import httpx

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field

TRANSPORT = None


class NotifyIn(BaseModel):
    channels: list[str] = Field(default_factory=list, max_length=20)
    webhook_url: str | None = Field(default=None, max_length=2000)


def _now():
    return datetime.now(timezone.utc)


def _snippet(f):
    title = f.get("title") or f.get("rule_id") or "security finding"
    rid = f.get("rule_id") or ""
    repo = f.get("repo") or ""
    path = f.get("file") or ""
    line = f.get("line")
    loc = f"{path}:{line}" if path and line else path
    fix = f.get("remediation") or "Follow the remediation guidance in RAT Flea DevSec."
    sev = (f.get("severity") or "").upper()
    pri = f.get("priority") or ""
    return {
        "github_pr_comment": f"**RAT Flea DevSec** — {sev} {pri}: {title}\n\n"
                             f"Repository: `{repo}` · `{loc}`\n\n{fix}\n\n"
                             f"Rule: `{rid}` · Finding: `{f.get('id')}`",
        "gitlab_mr_note": f"RAT Flea DevSec: {sev} {pri} — {title}\nRepository: {repo} · {loc}\n{fix}\nRule: {rid}",
        "azure_pr_thread": f"RAT Flea DevSec {sev} {pri}: {title} ({repo} {loc}). {fix} Rule {rid}.",
        "slack_message": f"RAT Flea DevSec: {sev} {pri} finding in {repo}: {title} ({loc}). {fix}",
        "teams_message": f"RAT Flea DevSec {sev} {pri} in {repo}: {title} at {loc}. {fix}",
        "ide_quick_fix": f"// RAT Flea DevSec {rid}: {title}\n// {fix}",
    }


def _send_webhook(url, payload):
    if not url or not url.startswith("https://"):
        return {"channel": "webhook", "sent": False, "reason": "webhook_url must be https"}
    if TRANSPORT is None:
        from . import netguard
        try:
            netguard.check(url)
        except netguard.InternalAddress as e:
            return {"channel": "webhook", "sent": False, "reason": str(e)}
    client = httpx.Client(timeout=15, transport=TRANSPORT) if TRANSPORT else httpx.Client(timeout=15)
    try:
        r = client.post(url, json=payload)
        return {"channel": "webhook", "sent": r.status_code < 300, "status": r.status_code}
    except Exception as e:  # noqa: BLE001
        return {"channel": "webhook", "sent": False, "reason": str(e)}


def register(app, M):
    ctx = M.ctx

    @app.get("/api/v1/developer-feedback/{fid}")
    def get_feedback(fid, c=Depends(ctx("findings:read"))):
        f = c.store.get_finding(fid)
        if not f:
            raise HTTPException(404, "finding not found")
        return {"finding_id": fid, "snippets": _snippet(f)}

    @app.post("/api/v1/developer-feedback/{fid}/notify")
    def notify(fid, body: NotifyIn, c=Depends(ctx("findings:triage"))):
        f = c.store.get_finding(fid)
        if not f:
            raise HTTPException(404, "finding not found")
        snippets = _snippet(f)
        results = []
        for ch in body.channels or []:
            if ch == "webhook":
                results.append(_send_webhook(body.webhook_url, {"source": "rat-flea-devsec", "finding": f, "snippets": snippets}))
            else:
                results.append({"channel": ch, "sent": False, "reason": "copy the snippet from GET /api/v1/developer-feedback/{id}"})
        c.store.audit_event("developer_feedback.notified", c.p.actor, {"finding": fid, "channels": body.channels or []})
        return {"finding_id": fid, "results": results, "snippets": snippets}

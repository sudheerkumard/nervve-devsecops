# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Policy-as-code evaluation and clear CI gate decisions.

The same policy file used by the platform can be evaluated against a set of findings. A CI job can call the
endpoint and fail when the decision is 'block'.
"""
from datetime import datetime, timezone

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field


class FindingsIn(BaseModel):
    findings: list[dict] = Field(default_factory=list, max_length=5000)


def _match(gate, f):
    when = gate.get("when") or {}
    for key, expected in when.items():
        if key == "scanner_status":
            if f.get("scanner_status") not in (expected if isinstance(expected, list) else [expected]):
                return False
        elif key == "kev":
            if bool(f.get("kev")) != bool(expected):
                return False
        elif key == "severity":
            vals = expected if isinstance(expected, list) else [expected]
            if f.get("severity") not in vals:
                return False
        elif key == "reachable":
            if bool(f.get("reachable")) != bool(expected):
                return False
        elif key == "engine":
            vals = expected if isinstance(expected, list) else [expected]
            if f.get("engine") not in vals:
                return False
        elif key == "rule_id":
            vals = expected if isinstance(expected, list) else [expected]
            if f.get("rule_id") not in vals:
                return False
        elif key == "mrs_gte":
            if float(f.get("mrs") or 0) < float(expected):
                return False
        else:
            return False
    return True


def evaluate(policy, findings):
    policy = policy or {}
    mode = policy.get("mode", "enforce")
    gates = policy.get("gates") or []
    blocking, warnings, monitored = [], [], []
    for f in findings or []:
        if f.get("status") not in (None, "open"):
            continue
        for gate in gates:
            if not _match(gate, f):
                continue
            action = gate.get("action", "monitor")
            item = {"gate_id": gate.get("id"), "rule_id": f.get("rule_id"), "finding_id": f.get("id"),
                    "title": f.get("title"), "severity": f.get("severity"), "action": action}
            if action == "block":
                blocking.append(item)
            elif action == "warn":
                warnings.append(item)
            else:
                monitored.append(item)
    if mode == "audit":
        decision = "pass"
    elif blocking:
        decision = "block"
    elif warnings:
        decision = "warn"
    else:
        decision = "pass"
    return {"decision": decision, "mode": mode, "blocking": blocking, "warnings": warnings, "monitored": monitored,
            "checked": len(findings or []), "evaluated_at": datetime.now(timezone.utc).isoformat()}


def register(app, M):
    ctx = M.ctx

    @app.get("/api/v1/policy/evaluate")
    def evaluate_current(repo: str | None = None, c=Depends(ctx("findings:read"))):
        fs = [f for f in (c.store.findings() or []) if (repo is None or f.get("repo") == repo)]
        policy = getattr(M, "POLICY", {}) or {}
        try:
            policy = M._effective_policy(c.store, repo) if repo and hasattr(M, "_effective_policy") else policy
        except Exception:  # noqa: BLE001
            policy = getattr(M, "POLICY", {}) or {}
        return evaluate(policy, fs)

    @app.post("/api/v1/policy/evaluate")
    def evaluate_submitted(body: FindingsIn, c=Depends(ctx("findings:read"))):
        policy = getattr(M, "POLICY", {}) or {}
        return evaluate(policy, body.findings)

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Policy-as-code evaluation and clear CI gate decisions.

The same policy file used by the platform can be evaluated against a set of findings. A CI job can call the
endpoint and fail when the decision is 'block'.
"""
import logging
from datetime import date, datetime, timezone

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field


logger = logging.getLogger("myelin.policy_gate")

_VALID_MODES = {"audit", "warn", "enforce"}
_OPEN_STATUSES = {None, "open", "under_investigation"}


class FindingsIn(BaseModel):
    findings: list[dict] = Field(default_factory=list, max_length=5000)


def _as_float(value, default=0.0):
    try:
        return float(value if value is not None else default)
    except (TypeError, ValueError):
        return None


def _match(gate, f):
    if not isinstance(gate, dict) or not isinstance(f, dict):
        return False
    when = gate.get("when")
    if not isinstance(when, dict):
        return False
    for key, expected in when.items():
        if key == "scanner_status":
            vals = expected if isinstance(expected, list) else [expected]
            if f.get("scanner_status") not in vals:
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
            mrs = _as_float(f.get("mrs"), 0.0)
            threshold = _as_float(expected, 0.0)
            if mrs is None or threshold is None or mrs < threshold:
                return False
        elif key == "min_severity":
            from myelin_engine.scoring import SEV_ORDER
            if SEV_ORDER.get(f.get("severity"), 0) < SEV_ORDER.get(expected, 0):
                return False
        else:
            # Unknown keys fail closed: a typo must never silently pass.
            return False
    return True


def _exception_applies(f, ex, today):
    if not isinstance(ex, dict):
        return False
    # Expiry: support both "expires" (policy file) and "expires_at" (stored exception).
    expiry_raw = ex.get("expires") or ex.get("expires_at")
    if expiry_raw:
        try:
            expiry = str(expiry_raw)[:10]
            if expiry < today:
                return False
        except (TypeError, ValueError):
            return False
    match = ex.get("match")
    if not isinstance(match, dict):
        return False
    # A broad exception must never turn a failed required scanner into a pass unless
    # explicitly opted in.
    if f.get("scanner_status") == "required_error" and ex.get("allow_scanner_failure") is not True:
        return False
    return all(f.get(k) == v for k, v in match.items())


def evaluate(policy, findings):
    policy = policy if isinstance(policy, dict) else {}
    mode = policy.get("mode", "enforce")
    if mode not in _VALID_MODES:
        raise ValueError(f"policy mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")
    gates = policy.get("gates")
    if not isinstance(gates, list):
        gates = []
    exceptions = policy.get("exceptions")
    if not isinstance(exceptions, list):
        exceptions = []

    today = date.today().isoformat()
    blocking, warnings, monitored, excepted_items = [], [], [], []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        if f.get("status") not in _OPEN_STATUSES:
            continue
        # Pick the first applicable exception for this finding (if any).
        applicable_ex = None
        for ex in exceptions:
            if _exception_applies(f, ex, today):
                applicable_ex = ex
                break

        for gate in gates:
            if not isinstance(gate, dict):
                continue
            if not _match(gate, f):
                continue
            action = gate.get("action", "monitor")
            if action not in ("block", "warn", "monitor"):
                action = "monitor"
            item = {"gate_id": gate.get("id"), "rule_id": f.get("rule_id"), "finding_id": f.get("id"),
                    "title": f.get("title"), "severity": f.get("severity"), "action": action}
            if applicable_ex is not None:
                excepted_items.append({**item, "exception": applicable_ex.get("id")})
                continue
            if action == "block":
                blocking.append(item)
            elif action == "warn":
                warnings.append(item)
            else:
                monitored.append(item)

    blocks = [i for i in blocking]
    warns = [i for i in warnings]
    observed_decision = "block" if blocks else "warn" if warns else "pass"
    if mode == "audit":
        decision = "pass"
    elif mode == "warn":
        decision = "warn" if observed_decision != "pass" else "pass"
    else:
        decision = observed_decision

    return {
        "decision": decision,
        "mode": mode,
        "observed_decision": observed_decision,
        "would_block": bool(blocks),
        "blocking": blocking,
        "warnings": warnings,
        "monitored": monitored,
        "checked": len(findings or []),
        "excepted": len(excepted_items),
        "exceptions_applied": excepted_items[:500],
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }


def register(app, M):
    ctx = M.ctx

    @app.get("/api/v1/policy/evaluate")
    def evaluate_current(repo: str | None = None, c=Depends(ctx("findings:read"))):
        fs = [f for f in (c.store.findings() or []) if (repo is None or f.get("repo") == repo)]
        policy = getattr(M, "POLICY", {}) or {}
        try:
            if repo and hasattr(M, "_effective_policy"):
                policy = M._effective_policy(c.store, repo)
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("effective policy resolution failed: %s", exc)
            policy = getattr(M, "POLICY", {}) or {}
        result = evaluate(policy, fs)
        try:
            c.store.audit_event("policy.evaluated", c.p.actor,
                                {"text": f"policy evaluated: {result['decision']}", "repo": repo,
                                 "mode": result["mode"], "blocking": len(result["blocking"]),
                                 "warnings": len(result["warnings"])})
        except Exception:  # noqa: BLE001
            pass
        return result

    @app.post("/api/v1/policy/evaluate")
    def evaluate_submitted(body: FindingsIn, c=Depends(ctx("findings:read"))):
        policy = getattr(M, "POLICY", {}) or {}
        try:
            result = evaluate(policy, body.findings)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        try:
            c.store.audit_event("policy.evaluated", c.p.actor,
                                {"text": f"policy evaluated: {result['decision']}", "mode": result["mode"],
                                 "blocking": len(result["blocking"]), "warnings": len(result["warnings"]),
                                 "checked": result["checked"]})
        except Exception:  # noqa: BLE001
            pass
        return result

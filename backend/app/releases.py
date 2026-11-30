# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release promotion: security gates, quality gates, penetration-test evidence and approvals for every stage.

A build (repository + commit) moves through ordered stages, by default QA and then production. Each stage has its
own rules (set per tenant):

  security    a completed scan of this exact commit; the policy decision; every required check ran; no more open
              findings of each severity than allowed
  quality     test results and code coverage uploaded by the pipeline for this commit: tests ran, none failed (or at
              most N), coverage at least X%
  dast        a live application / API test run against the deployment of this build in the previous stage, with
              no more open findings than allowed
  pentest     a recorded penetration test (manual or automated) for this commit or recent enough, passed, with no
              more open findings than allowed
  approvals   N approvals by people holding the listed roles; never the requester; distinct people; MFA if required;
              approvals expire after a number of days
  after       stages this build must already have been promoted to (QA before production)

The pipeline asks for a promotion, people approve it, and the stage gate is called right before the deployment: it
checks everything again (fail closed) and records the promotion. Nothing here deploys anything.
"""
from __future__ import annotations

import copy
import uuid
from datetime import datetime, timedelta, timezone

SEVERITIES = ("critical", "high", "medium", "low")
APPROVER_ROLES = ("security_lead", "policy_approver", "tenant_admin")

DEFAULT_STAGES = [
    {"name": "qa", "label": "QA", "after": [],
     "security": {"scope": "all", "required_engines": ["sast", "sca", "secrets", "iac"], "allow_warn": True,
                  "max_open": {"critical": 0}},
     "quality": {"required": True, "max_failed": 0, "min_coverage": 60, "max_age_days": 7},
     "dast": {"required": False, "max_open": {"critical": 0, "high": 0}, "max_age_days": 7},
     "pentest": {"required": False, "same_commit": False, "max_age_days": 365, "max_open": {"critical": 0, "high": 0}},
     "approvals": {"count": 1, "roles": list(APPROVER_ROLES), "mfa": False, "valid_days": 7}},
    {"name": "production", "label": "Production", "after": ["qa"],
     "security": {"scope": "all", "required_engines": ["sast", "sca", "secrets", "iac", "cicd", "supply"],
                  "allow_warn": False, "max_open": {"critical": 0, "high": 0}},
     "quality": {"required": True, "max_failed": 0, "min_coverage": 70, "max_age_days": 7},
     "dast": {"required": True, "max_open": {"critical": 0, "high": 0}, "max_age_days": 7},
     "pentest": {"required": True, "same_commit": False, "max_age_days": 365, "max_open": {"critical": 0, "high": 0}},
     "approvals": {"count": 2, "roles": ["security_lead", "policy_approver", "tenant_admin"], "mfa": True, "valid_days": 3}},
]


class ReleaseError(ValueError):
    def __init__(self, msg, status=422):
        super().__init__(msg)
        self.status = status


def now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: datetime) -> str:
    return d.isoformat()


def _dt(v) -> datetime | None:
    if not v:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def same_commit(a: str | None, b: str | None) -> bool:
    a, b = (a or "").lower(), (b or "").lower()
    return bool(a and b) and (a.startswith(b) or b.startswith(a)) and min(len(a), len(b)) >= 7


# --------------------------------------------------------------------------- stage rules
def validate_stages(stages) -> list[dict]:
    """Check and normalise a tenant's stage list. Raises ReleaseError with a readable reason."""
    if not isinstance(stages, list) or not stages:
        raise ReleaseError("stages must be a non-empty list")
    out, names = [], []
    for raw in stages:
        if not isinstance(raw, dict) or not str(raw.get("name") or "").strip():
            raise ReleaseError("every stage needs a name")
        name = str(raw["name"]).strip().lower()
        if not name.replace("-", "").replace("_", "").isalnum() or len(name) > 40:
            raise ReleaseError(f"stage name '{name}' must be letters, digits, - or _")
        if name in names:
            raise ReleaseError(f"stage '{name}' is listed twice")
        base = copy.deepcopy(next((s for s in DEFAULT_STAGES if s["name"] == name), DEFAULT_STAGES[0]))
        s = {"name": name, "label": str(raw.get("label") or name.title())[:60], "after": list(raw.get("after") or [])}
        for part in ("security", "quality", "dast", "pentest", "approvals"):
            merged = {**base[part], **(raw.get(part) or {})}
            if "max_open" in merged:
                mo = merged["max_open"] or {}
                if set(mo) - set(SEVERITIES) or any(v is not None and (not isinstance(v, int) or v < 0) for v in mo.values()):
                    raise ReleaseError(f"{name}.{part}.max_open takes critical/high/medium/low with whole numbers")
                merged["max_open"] = mo
            s[part] = merged
        for a in s["after"]:
            if a not in names:
                raise ReleaseError(f"stage '{name}' comes after '{a}', which must be listed before it")
        ap = s["approvals"]
        if not isinstance(ap.get("count"), int) or ap["count"] < 0 or ap["count"] > 10:
            raise ReleaseError(f"{name}.approvals.count must be 0–10")
        if set(ap.get("roles") or []) - set(APPROVER_ROLES):
            raise ReleaseError(f"{name}.approvals.roles may only be {', '.join(APPROVER_ROLES)}")
        q = s["quality"]
        if q.get("min_coverage") is not None and not 0 <= float(q["min_coverage"]) <= 100:
            raise ReleaseError(f"{name}.quality.min_coverage must be 0–100")
        names.append(name)
        out.append(s)
    return out


def stages(store) -> list[dict]:
    recs = sorted(store.release_records("stages"), key=lambda r: r.get("updated_at") or "", reverse=True)
    rec = recs[0] if recs else None
    return rec["stages"] if rec and rec.get("stages") else copy.deepcopy(DEFAULT_STAGES)


def stage(store, name: str) -> dict:
    s = next((x for x in stages(store) if x["name"] == (name or "").lower()), None)
    if not s:
        raise ReleaseError(f"unknown stage '{name}'; configured stages: {', '.join(x['name'] for x in stages(store))}", 404)
    return s


def save_stages(store, items, actor) -> list[dict]:
    clean = validate_stages(items)
    # a new record per change: the newest applies and earlier versions stay as history
    store.save_release_record("stages", {"id": str(uuid.uuid4()), "stages": clean, "updated_by": actor,
                                         "updated_at": _iso(now())}, actor, "release.stages.updated")
    return clean


# --------------------------------------------------------------------------- evidence
def record_quality(store, body: dict, actor: str) -> dict:
    tests = body.get("tests") or {}
    total, failed = int(tests.get("total") or 0), int(tests.get("failed") or 0) + int(tests.get("errors") or 0)
    if total < 0 or failed < 0 or failed > total:
        raise ReleaseError("tests.failed cannot exceed tests.total")
    cov = body.get("coverage")
    if cov is not None and not 0 <= float(cov) <= 100:
        raise ReleaseError("coverage is a percentage, 0–100")
    item = {"id": str(uuid.uuid4()), "repo": body["repo"], "commit": body["commit"],
            "tests": {"total": total, "failed": failed, "skipped": int(tests.get("skipped") or 0)},
            "coverage": None if cov is None else round(float(cov), 2), "source": str(body.get("source") or "")[:200],
            "recorded_by": actor, "recorded_at": _iso(now())}
    return store.save_release_record("quality", item, actor, "release.quality.recorded")


def record_pentest(store, body: dict, actor: str) -> dict:
    if body.get("result") not in ("pass", "fail"):
        raise ReleaseError("result must be pass or fail")
    performed = _dt(body.get("performed_at")) or now()
    if performed > now() + timedelta(days=1):
        raise ReleaseError("performed_at is in the future")
    open_ = {k: int((body.get("open") or {}).get(k) or 0) for k in SEVERITIES}
    item = {"id": str(uuid.uuid4()), "repo": body["repo"], "commit": body.get("commit") or None,
            "version": str(body.get("version") or "")[:100] or None, "tester": str(body.get("tester") or "")[:200],
            "scope": str(body.get("scope") or "")[:1000], "result": body["result"], "open": open_,
            "performed_at": _iso(performed), "report_sha256": str(body.get("report_sha256") or "")[:64] or None,
            "report_url": str(body.get("report_url") or "")[:500] or None, "recorded_by": actor, "recorded_at": _iso(now())}
    if not item["tester"]:
        raise ReleaseError("tester is required (person or firm that performed the test)")
    return store.save_release_record("pentest", item, actor, "release.pentest.recorded")


# --------------------------------------------------------------------------- checks
def _check(cid, label, ok, detail, pending=False):
    return {"id": cid, "label": label, "status": "pending" if pending and not ok else ("pass" if ok else "fail"),
            "detail": detail}


def _over(counts: dict, limits: dict) -> list[str]:
    return [f"{counts.get(k, 0)} {k} (allowed {v})" for k, v in (limits or {}).items() if v is not None and counts.get(k, 0) > v]


def evaluate(store, repo: str, commit: str, st: dict, *, security_gate, dast_target: str | None = None) -> list[dict]:
    """Every automated check for promoting repo@commit to stage st (approvals are counted separately).
    security_gate(repo, commit, scope, require) -> the deployment-gate result, or None when the commit was not scanned."""
    out = []
    t = now()
    promos = store.release_records("promotion")
    for prev in st.get("after") or []:
        done = [p for p in promos if p["repo"] == repo and same_commit(p["commit"], commit) and p["stage"] == prev
                and p["status"] == "promoted"]
        out.append(_check(f"after.{prev}", f"Promoted to {prev} first", bool(done),
                          f"deployed to {prev} on {done[0]['promoted_at'][:16]}" if done else
                          f"this commit has not been deployed to {prev} yet"))
    # security
    sec = st["security"]
    g = security_gate(repo, commit, sec.get("scope", "all"), ",".join(sec.get("required_engines") or []))
    if g is None:
        out.append(_check("security.scan", "Security scan of this commit", False, "no scan of this commit: scan it first"))
    else:
        out.append(_check("security.scan", "Security scan of this commit", True,
                          f"scanned {str(g.get('scanned_at') or '')[:16]} · {len(g.get('engines') or [])} areas"))
        missing = g.get("missing_engines") or []
        out.append(_check("security.coverage", "Required security checks completed", not missing,
                          "all required checks ran: " + ", ".join(sec.get("required_engines") or []) if not missing
                          else "not run or incomplete: " + ", ".join(missing)))
        ok = g["decision"] == "pass" or (g["decision"] == "warn" and sec.get("allow_warn"))
        why = "required checks did not all run" if missing and g["decision"] == "block" and not g.get("blocking") else \
            f"{g.get('blocking', 0)} blocking, {g.get('warnings', 0)} warnings"
        out.append(_check("security.policy", "Security policy decision", ok, f"{g['decision']} · {why}"))
        counts = {k: 0 for k in SEVERITIES}
        for f in store.findings():
            if f.get("repo") == repo and f.get("status") == "open" and f.get("engine") != "meta" and f.get("severity") in counts:
                counts[f["severity"]] += 1
        over = _over(counts, sec.get("max_open"))
        out.append(_check("security.open", "Open findings within limits", not over,
                          "within limits: " + ", ".join(f"{counts[k]} {k}" for k in SEVERITIES) if not over else "over limit: " + "; ".join(over)))
    # quality
    q = st["quality"]
    if q.get("required"):
        recs = sorted((r for r in store.release_records("quality") if r["repo"] == repo and same_commit(r["commit"], commit)),
                      key=lambda r: r["recorded_at"], reverse=True)
        r = recs[0] if recs else None
        fresh = r and (_dt(r["recorded_at"]) or t) > t - timedelta(days=q.get("max_age_days") or 3650)
        if not r:
            out.append(_check("quality.tests", "Automated tests passed", False, "no test results uploaded for this commit"))
        else:
            tt = r["tests"]
            ok = tt["total"] > 0 and tt["failed"] <= (q.get("max_failed") or 0) and fresh
            out.append(_check("quality.tests", "Automated tests passed", ok,
                              f"{tt['total']} tests, {tt['failed']} failed, {tt['skipped']} skipped"
                              + ("" if fresh else " · results are too old") + (" · no tests ran" if tt["total"] == 0 else "")))
            mc = q.get("min_coverage")
            if mc is not None:
                cov = r.get("coverage")
                out.append(_check("quality.coverage", f"Code coverage at least {mc:g}%", cov is not None and cov >= mc,
                                  "no coverage uploaded" if cov is None else f"{cov:g}% covered"))
    # live application test of the deployment in the previous stage
    d = st["dast"]
    if d.get("required"):
        if not dast_target:
            out.append(_check("dast.run", "Live application / API test", False, "name the DAST target tested for this build"))
        else:
            since = None
            for prev in st.get("after") or []:
                p = next((p for p in promos if p["repo"] == repo and same_commit(p["commit"], commit) and p["stage"] == prev
                          and p["status"] == "promoted"), None)
                since = _dt(p["promoted_at"]) if p else since
            runs = [s for s in store.pipelines() if s.get("repo") == dast_target and "dast" in (s.get("engines") or ["dast"])]
            runs = [s for s in runs if _dt(s.get("started")) and (since is None or _dt(s["started"]) >= since)
                    and _dt(s["started"]) > t - timedelta(days=d.get("max_age_days") or 3650)]
            if not runs:
                out.append(_check("dast.run", "Live application / API test", False,
                                  f"no test of {dast_target}" + (" since this build was deployed to " + ", ".join(st["after"]) if since else "")
                                  + " within the allowed time"))
            else:
                last = max(runs, key=lambda s: s["started"])
                counts = {k: 0 for k in SEVERITIES}
                for f in store.findings():
                    if f.get("repo") == dast_target and f.get("status") == "open" and f.get("engine") == "dast" and f.get("severity") in counts:
                        counts[f["severity"]] += 1
                over = _over(counts, d.get("max_open"))
                out.append(_check("dast.run", "Live application / API test", not over,
                                  f"{dast_target} tested {str(last['started'])[:16]}" + (" · over limit: " + "; ".join(over) if over else
                                                                                       " · within limits")))
    # penetration test
    pt = st["pentest"]
    if pt.get("required"):
        recs = [r for r in store.release_records("pentest") if r["repo"] == repo
                and (same_commit(r.get("commit"), commit) or (not pt.get("same_commit")
                     and (_dt(r["performed_at"]) or t) > t - timedelta(days=pt.get("max_age_days") or 365)))]
        r = max(recs, key=lambda r: r["performed_at"]) if recs else None
        if not r:
            out.append(_check("pentest", "Penetration test", False,
                              "no penetration test recorded for this commit" if pt.get("same_commit") else
                              f"no penetration test recorded in the last {pt.get('max_age_days') or 365} days"))
        else:
            over = _over(r["open"], pt.get("max_open"))
            ok = r["result"] == "pass" and not over
            out.append(_check("pentest", "Penetration test", ok,
                              f"{r['result']} by {r['tester']} on {r['performed_at'][:10]}" + (" · over limit: " + "; ".join(over) if over else "")))
    return out


# --------------------------------------------------------------------------- promotions
def _approvals_check(p, st):
    need = st["approvals"]["count"]
    got = [a for a in p.get("approvals") or [] if a["decision"] == "approved"]
    valid = st["approvals"].get("valid_days") or 30
    fresh = [a for a in got if (_dt(a["at"]) or now()) > now() - timedelta(days=valid)]
    detail = (", ".join(f"{a['by']} ({a['at'][:16]})" for a in fresh) or "none yet") \
        + (f" · {len(got) - len(fresh)} expired" if len(got) > len(fresh) else "")
    return _check("approvals", f"{need} approval(s)" if need else "No approval required", len(fresh) >= need, detail, pending=True)


def _status(p, checks, st):
    if p["status"] in ("rejected", "promoted"):
        return p["status"]
    if any(c["status"] == "fail" for c in checks if c["id"] != "approvals"):
        return "blocked"
    return "approved" if _approvals_check(p, st)["status"] == "pass" else "awaiting_approval"


def request(store, body: dict, actor: str, *, security_gate) -> dict:
    st = stage(store, body["stage"])
    repo, commit = body["repo"], body["commit"]
    if len(commit) < 7:
        raise ReleaseError("give the full commit SHA (at least 7 characters)")
    open_ = next((p for p in store.release_records("promotion") if p["repo"] == repo and same_commit(p["commit"], commit)
                  and p["stage"] == st["name"] and p["status"] in ("blocked", "awaiting_approval", "approved")), None)
    p = open_ or {"id": str(uuid.uuid4()), "repo": repo, "commit": commit, "stage": st["name"], "requested_by": actor,
                  "requested_at": _iso(now()), "approvals": [], "status": "blocked"}
    p["dast_target"] = body.get("dast_target") or p.get("dast_target")
    p["note"] = str(body.get("note") or p.get("note") or "")[:1000]
    return refresh(store, p, actor, security_gate=security_gate, event="release.promotion.requested" if not open_ else "release.promotion.evaluated")


def refresh(store, p: dict, actor: str, *, security_gate, event="release.promotion.evaluated") -> dict:
    st = stage(store, p["stage"])
    checks = evaluate(store, p["repo"], p["commit"], st, security_gate=security_gate, dast_target=p.get("dast_target"))
    checks.append(_approvals_check(p, st))
    p["checks"], p["evaluated_at"] = checks, _iso(now())
    p["status"] = _status(p, checks, st)
    p["rules"] = {"approvals": st["approvals"]["count"], "mfa": bool(st["approvals"].get("mfa")),
                  "roles": st["approvals"].get("roles"), "stage_label": st["label"]}
    return store.save_release_record("promotion", p, actor, event)


def get(store, pid: str) -> dict:
    p = next((x for x in store.release_records("promotion") if x["id"] == pid), None)
    if not p:
        raise ReleaseError("promotion not found", 404)
    return p


def review(store, pid: str, decision: str, note: str, principal, *, security_gate, mfa_ok: bool) -> dict:
    p = get(store, pid)
    st = stage(store, p["stage"])
    if p["status"] in ("promoted", "rejected"):
        raise ReleaseError(f"this promotion is already {p['status']}", 409)
    actor = principal.actor
    if actor == p["requested_by"]:
        raise ReleaseError("the person who asked for a promotion cannot approve or reject it", 403)
    if not set(principal.roles) & set(st["approvals"].get("roles") or APPROVER_ROLES):
        raise ReleaseError(f"approving {st['label']} needs one of these roles: {', '.join(st['approvals'].get('roles') or [])}", 403)
    if st["approvals"].get("mfa") and not mfa_ok:
        raise ReleaseError(f"approving {st['label']} needs a sign-in with multi-factor authentication", 403)
    if any(a["by"] == actor and a["decision"] == "approved" for a in p.get("approvals") or []):
        raise ReleaseError("you have already approved this promotion; another person must approve it", 409)
    if decision == "approved" and p["status"] == "blocked":
        raise ReleaseError("checks are failing; fix them and re-evaluate before approving", 409)
    p.setdefault("approvals", []).append({"by": actor, "decision": decision, "note": note[:1000], "at": _iso(now())})
    if decision == "rejected":
        p["status"] = "rejected"
        p["rejected_by"] = actor
        return store.save_release_record("promotion", p, actor, "release.promotion.rejected")
    return refresh(store, p, actor, security_gate=security_gate, event="release.promotion.approved")


def gate(store, repo: str, commit: str, stage_name: str, actor: str, *, security_gate, record: bool = True) -> dict:
    """Called by the pipeline right before deploying. Allows only an approved promotion whose checks still pass now;
    with record=True the promotion is marked as deployed. Anything else blocks (fail closed)."""
    st = stage(store, stage_name)
    p = next((x for x in sorted(store.release_records("promotion"), key=lambda x: x["requested_at"], reverse=True)
              if x["repo"] == repo and same_commit(x["commit"], commit) and x["stage"] == st["name"]
              and x["status"] in ("approved", "awaiting_approval", "blocked", "promoted")), None)
    if not p:
        return {"decision": "block", "stage": st["name"], "reason": f"no promotion requested for {repo}@{commit[:12]} to {st['label']}",
                "checks": []}
    if p["status"] == "promoted":
        return {"decision": "allow", "stage": st["name"], "promotion_id": p["id"], "reason": "already promoted", "checks": p["checks"]}
    p = refresh(store, p, actor, security_gate=security_gate, event="release.gate.checked")
    if p["status"] != "approved":
        failing = [c["label"] + ": " + c["detail"] for c in p["checks"] if c["status"] != "pass"]
        return {"decision": "block", "stage": st["name"], "promotion_id": p["id"], "status": p["status"],
                "reason": "; ".join(failing) or p["status"], "checks": p["checks"]}
    if record:
        p["status"], p["promoted_at"], p["promoted_by"] = "promoted", _iso(now()), actor
        p = store.save_release_record("promotion", p, actor, "release.promoted")
    return {"decision": "allow", "stage": st["name"], "promotion_id": p["id"], "status": p["status"], "checks": p["checks"]}

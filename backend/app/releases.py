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
              approvals expire after a number of days. With mode "change" the approval of the change request in the
              organisation's ITSM (the CAB decision) is the approval; with "both" people and the CAB must approve
  hotfix      an expedited route for production incidents: every check still runs, only the approvals are replaced
              by the stage's hotfix approvals (for example one senior reviewer, or the emergency CAB)
  after       stages this build must already have been promoted to (QA before production)

Deployment outcomes (success, failure, rollback) reported after each deployment give the DORA metrics.

The pipeline asks for a promotion, people approve it, and the stage gate is called right before the deployment: it
checks everything again (fail closed) and records the promotion. Nothing here deploys anything.
"""
from __future__ import annotations

import copy
import re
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
     "artifacts": {"required": False, "require_signature": False},
     "approvals": {"count": 1, "roles": list(APPROVER_ROLES), "mfa": False, "valid_days": 7, "mode": "people"},
     "hotfix": {"enabled": False, "approvals": {"count": 1, "roles": list(APPROVER_ROLES), "mfa": False, "valid_days": 1, "mode": "people"}}},
    {"name": "production", "label": "Production", "after": ["qa"],
     "security": {"scope": "all", "required_engines": ["sast", "sca", "secrets", "iac", "cicd", "supply"],
                  "allow_warn": False, "max_open": {"critical": 0, "high": 0}},
     "quality": {"required": True, "max_failed": 0, "min_coverage": 70, "max_age_days": 7},
     "dast": {"required": True, "max_open": {"critical": 0, "high": 0}, "max_age_days": 7},
     "pentest": {"required": True, "same_commit": False, "max_age_days": 365, "max_open": {"critical": 0, "high": 0}},
     "artifacts": {"required": False, "require_signature": False},
     "approvals": {"count": 2, "roles": ["security_lead", "policy_approver", "tenant_admin"], "mfa": True, "valid_days": 3,
                   "mode": "people"},
     "hotfix": {"enabled": False, "approvals": {"count": 1, "roles": ["security_lead", "policy_approver", "tenant_admin"],
                                                "mfa": True, "valid_days": 1, "mode": "people"}}},
]
APPROVAL_MODES = ("people", "change", "both")
OUTCOMES = ("success", "failure", "rolled_back")
# Hooks run after a promotion is saved (the Enterprise change-control integration registers here): fn(store, p, actor).
# A hook never changes the outcome of a request; its errors are logged and kept on the promotion.
AFTER_SAVE = []
AFTER_DEPLOYMENT = []            # hooks of the form fn(store, deployment, actor); same rules as AFTER_SAVE
HEALTH = ("healthy", "unhealthy", "unknown")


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
        for part in ("security", "quality", "dast", "pentest", "artifacts", "approvals", "hotfix"):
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
        hf = s["hotfix"]
        hf["approvals"] = {**base["hotfix"]["approvals"], **(hf.get("approvals") or {})}
        for label, ap in ((f"{name}.approvals", s["approvals"]), (f"{name}.hotfix.approvals", hf["approvals"])):
            if not isinstance(ap.get("count"), int) or ap["count"] < 0 or ap["count"] > 10:
                raise ReleaseError(f"{label}.count must be 0–10")
            if set(ap.get("roles") or []) - set(APPROVER_ROLES):
                raise ReleaseError(f"{label}.roles may only be {', '.join(APPROVER_ROLES)}")
            ap.setdefault("mode", "people")
            if ap["mode"] not in APPROVAL_MODES:
                raise ReleaseError(f"{label}.mode must be people, change (the CAB decision in your ITSM) or both")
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
    sonar = body.get("sonar")
    if sonar:
        st = str((sonar.get("projectStatus") or sonar).get("status") or "").upper()
        conds = (sonar.get("projectStatus") or sonar).get("conditions") or []
        if st not in ("OK", "WARN", "ERROR", "NONE"):
            raise ReleaseError("sonar must be the Sonar quality gate status (api/qualitygates/project_status)")
        item["sonar"] = {"status": st, "failed": [f"{c.get('metricKey')} {c.get('actualValue')} (limit {c.get('errorThreshold')})"
                                                   for c in conds if str(c.get("status")).upper() == "ERROR"][:20]}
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


# --------------------------------------------------------------------------- build artifacts
ARTIFACT_KINDS = {".zip": "zip", ".nupkg": "nuget", ".snupkg": "nuget", ".dacpac": "dacpac", ".bacpac": "dacpac", ".msi": "msi",
                  ".exe": "exe", ".dll": "dll", ".jar": "jar", ".war": "war", ".whl": "wheel", ".tgz": "tarball", ".tar.gz": "tarball",
                  ".bicep": "iac", ".sql": "sql", ".msix": "msix", ".apk": "apk", ".ipa": "ipa"}
SIGNATURE_METHODS = ("none", "cosign", "authenticode", "nuget", "gpg", "jarsigner", "other")
_SHA = re.compile(r"^[0-9a-f]{64}$")


def artifact_kind(name: str) -> str:
    low = name.lower()
    return next((k for ext, k in ARTIFACT_KINDS.items() if low.endswith(ext)), "other")


def record_artifact(store, body: dict, actor: str) -> dict:
    """Register a build artifact (zip, NuGet package, DACPAC ...) built from a commit: its SHA-256 and, when it was signed,
    how it was signed and whether the pipeline verified the signature."""
    name = str(body.get("name") or "").strip()[:300]
    sha = str(body.get("sha256") or "").lower().removeprefix("sha256:")
    if not name:
        raise ReleaseError("name is required (the artifact file name)")
    if not _SHA.match(sha):
        raise ReleaseError("sha256 must be the 64-character SHA-256 of the artifact")
    sig = body.get("signature") or {}
    method = str(sig.get("method") or "none").lower()
    if method not in SIGNATURE_METHODS:
        raise ReleaseError("signature.method must be " + ", ".join(SIGNATURE_METHODS))
    item = {"id": str(uuid.uuid4()), "repo": body["repo"], "commit": body["commit"], "name": name,
            "kind": artifact_kind(name), "version": str(body.get("version") or "")[:100] or None, "sha256": sha,
            "size": int(body["size"]) if body.get("size") is not None else None,
            "signature": {"method": method, "identity": str(sig.get("identity") or "")[:300] or None,
                          "verified": bool(sig.get("verified")) and method != "none"},
            "source": str(body.get("source") or "")[:200], "recorded_by": actor, "recorded_at": _iso(now())}
    if item["size"] is not None and item["size"] < 0:
        raise ReleaseError("size cannot be negative")
    # the same file registered again for the same commit replaces the earlier record
    for old in store.release_records("artifact"):
        if old["repo"] == item["repo"] and same_commit(old["commit"], item["commit"]) and old["name"] == name:
            item["id"] = old["id"]
    return store.save_release_record("artifact", item, actor, "release.artifact.recorded")


def artifacts(store, repo: str, commit: str) -> list[dict]:
    return sorted((r for r in store.release_records("artifact") if r["repo"] == repo and same_commit(r["commit"], commit)),
                  key=lambda r: r["name"])


def verify_artifact(store, repo: str, commit: str, name: str, sha256: str) -> dict:
    """Is this exact file the one the pipeline registered for the commit? Run before deploying it."""
    sha = str(sha256 or "").lower().removeprefix("sha256:")
    rec = next((r for r in artifacts(store, repo, commit) if r["name"] == name), None)
    if rec is None:
        return {"ok": False, "reason": f"{name} was never registered for this commit: it was not built by the pipeline", "recorded": None}
    if rec["sha256"] != sha:
        return {"ok": False, "reason": f"{name} does not match what the pipeline built (recorded {rec['sha256'][:12]}, found {sha[:12]})",
                "recorded": rec}
    return {"ok": True, "reason": "matches the build" + (f", signed ({rec['signature']['method']})" if rec["signature"]["verified"] else ", not signed"),
            "recorded": rec}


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
            if q.get("require_sonar"):
                sq = r.get("sonar")
                out.append(_check("quality.sonar", "Sonar quality gate passed", bool(sq) and sq["status"] in ("OK", "WARN"),
                                  "no Sonar quality gate status uploaded for this commit" if not sq else
                                  sq["status"] + ("" if not sq["failed"] else " · " + "; ".join(sq["failed"]))))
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
    # build artifacts
    ar = st.get("artifacts") or {}
    if ar.get("required"):
        recs = artifacts(store, repo, commit)
        if not recs:
            out.append(_check("artifacts", "Build artifacts registered", False,
                              "no artifact registered for this commit: run `myelin artifact register` after the build"))
        else:
            unsigned = [r["name"] for r in recs if not r["signature"]["verified"]] if ar.get("require_signature") else []
            out.append(_check("artifacts", "Build artifacts registered" + (" and signed" if ar.get("require_signature") else ""), not unsigned,
                              f"{len(recs)} registered: " + ", ".join(r["name"] for r in recs[:5])
                              + (f" · not signed or not verified: {', '.join(unsigned[:5])}" if unsigned else "")))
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
def approval_rules(p, st) -> dict:
    """The approvals this promotion needs: the stage's, or its hotfix approvals for an approved hotfix request."""
    if p.get("hotfix") and (st.get("hotfix") or {}).get("enabled"):
        return st["hotfix"]["approvals"]
    return st["approvals"]


def _approvals_check(p, st):
    rules = approval_rules(p, st)
    mode, valid = rules.get("mode") or "people", rules.get("valid_days") or 30
    fresh_at = now() - timedelta(days=valid)
    got = [a for a in p.get("approvals") or [] if a["decision"] == "approved"]
    people = [a for a in got if a.get("source") != "change" and (_dt(a["at"]) or now()) > fresh_at]
    cab = [a for a in got if a.get("source") == "change" and (_dt(a["at"]) or now()) > fresh_at]
    expired = len(got) - len(people) - len(cab)
    need = rules["count"] if mode in ("people", "both") else 0
    ok = len(people) >= need and (mode == "people" or bool(cab))
    parts = [f"{a['by']} ({a['at'][:16]})" for a in people] + [f"CAB: {a['by']} on change {a.get('change_id', '')} ({a['at'][:16]})" for a in cab]
    waiting = [] if ok else ([f"{need - len(people)} more approver(s)"] if len(people) < need else []) + \
        (["the change request's CAB approval"] if mode != "people" and not cab else [])
    detail = (", ".join(parts) or "none yet") + (f" · {expired} expired" if expired else "") + \
        (" · waiting for " + " and ".join(waiting) if waiting else "")
    label = {"people": f"{need} approval(s)" if need else "No approval required",
             "change": "Change request approved (CAB)", "both": f"{need} approval(s) and CAB approval"}[mode]
    if p.get("hotfix"):
        label = "Hotfix: " + label
    return _check("approvals", label, ok, detail, pending=True)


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
    if body.get("hotfix"):
        if not (st.get("hotfix") or {}).get("enabled"):
            raise ReleaseError(f"the hotfix route is not enabled for {st['label']}", 409)
        reason = str(body.get("hotfix_reason") or "").strip()
        if len(reason) < 5:
            raise ReleaseError("a hotfix needs a reason, for example the incident number")
        p["hotfix"], p["hotfix_reason"] = True, reason[:500]
    return refresh(store, p, actor, security_gate=security_gate, event="release.promotion.requested" if not open_ else "release.promotion.evaluated")


def refresh(store, p: dict, actor: str, *, security_gate, event="release.promotion.evaluated") -> dict:
    st = stage(store, p["stage"])
    checks = evaluate(store, p["repo"], p["commit"], st, security_gate=security_gate, dast_target=p.get("dast_target"))
    checks.append(_approvals_check(p, st))
    p["checks"], p["evaluated_at"] = checks, _iso(now())
    p["status"] = _status(p, checks, st)
    rules = approval_rules(p, st)
    p["rules"] = {"approvals": rules["count"], "mfa": bool(rules.get("mfa")), "roles": rules.get("roles"),
                  "mode": rules.get("mode") or "people", "stage_label": st["label"], "hotfix": bool(p.get("hotfix"))}
    return _saved(store, p, actor, event)


def _saved(store, p, actor, event):
    p = store.save_release_record("promotion", p, actor, event)
    for hook in AFTER_SAVE:
        try:
            hook(store, p, actor)
        except Exception:  # noqa: BLE001 - an integration never changes the decision
            import logging
            logging.getLogger("myelin.releases").exception("release hook failed for promotion %s", p.get("id"))
    return p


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
    rules = approval_rules(p, st)
    if actor == p["requested_by"]:
        raise ReleaseError("the person who asked for a promotion cannot approve or reject it", 403)
    if rules.get("mode") == "change" and decision == "approved":
        raise ReleaseError(f"{st['label']} is approved through the change request (CAB) in your ITSM, not in RAT Flea", 409)
    if not set(principal.roles) & set(rules.get("roles") or APPROVER_ROLES):
        raise ReleaseError(f"approving {st['label']} needs one of these roles: {', '.join(rules.get('roles') or [])}", 403)
    if rules.get("mfa") and not mfa_ok:
        raise ReleaseError(f"approving {st['label']} needs a sign-in with multi-factor authentication", 403)
    if any(a["by"] == actor and a["decision"] == "approved" for a in p.get("approvals") or []):
        raise ReleaseError("you have already approved this promotion; another person must approve it", 409)
    if decision == "approved" and p["status"] == "blocked":
        raise ReleaseError("checks are failing; fix them and re-evaluate before approving", 409)
    p.setdefault("approvals", []).append({"by": actor, "decision": decision, "note": note[:1000], "at": _iso(now())})
    if decision == "rejected":
        p["status"] = "rejected"
        p["rejected_by"] = actor
        return _saved(store, p, actor, "release.promotion.rejected")
    return refresh(store, p, actor, security_gate=security_gate, event="release.promotion.approved")


def change_decision(store, pid: str, decision: str, approver: str, change_id: str, note: str, *, security_gate) -> dict:
    """The CAB decision on a promotion's change request, reported by the organisation's ITSM (Enterprise change
    control). Counts only for stages whose approvals mode is change or both."""
    p = get(store, pid)
    st = stage(store, p["stage"])
    if p["status"] in ("promoted", "rejected"):
        return p
    if (approval_rules(p, st).get("mode") or "people") == "people":
        raise ReleaseError(f"{st['label']} is not approved through change requests", 409)
    approver = (str(approver or "").strip() or "CAB")[:200]
    if approver.lower() == str(p.get("requested_by") or "").lower():
        raise ReleaseError("the person who asked for a promotion cannot approve its change request", 403)
    actor = f"change:{change_id}"
    p.setdefault("approvals", []).append({"by": approver, "decision": decision, "note": str(note or "")[:1000], "at": _iso(now()),
                                          "source": "change", "change_id": str(change_id)[:100]})
    if decision == "rejected":
        p["status"], p["rejected_by"] = "rejected", f"CAB ({approver})"
        return _saved(store, p, actor, "release.change.rejected")
    return refresh(store, p, actor, security_gate=security_gate, event="release.change.approved")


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
        p = _saved(store, p, actor, "release.promoted")
    return {"decision": "allow", "stage": st["name"], "promotion_id": p["id"], "status": p["status"], "checks": p["checks"]}


# --------------------------------------------------------------------------- deployments and DORA metrics
def record_deployment(store, body: dict, actor: str) -> dict:
    """The outcome of a deployment, reported by the pipeline after its post-deploy checks (or by GitHub deployment
    statuses): success, failure, or rolled_back. These records give the DORA metrics."""
    st = stage(store, body["stage"])
    if body.get("outcome") not in OUTCOMES:
        raise ReleaseError("outcome must be success, failure or rolled_back")
    commit = str(body.get("commit") or "")
    if len(commit) < 7:
        raise ReleaseError("give the full commit SHA (at least 7 characters)")
    health = _health(body.get("health"))
    outcome, note = body["outcome"], str(body.get("note") or "")
    if outcome == "success" and health["status"] == "unhealthy":
        outcome = "failure"                      # post-deploy verification (G6) failed: the deployment did not succeed
        note = (note + " " if note else "") + "Post-deploy health check failed: " + (", ".join(
            c["name"] for c in health["checks"] if c["status"] != "pass") or "unhealthy") + "."
    finished = _dt(body.get("finished_at")) or now()
    if finished > now() + timedelta(hours=1):
        raise ReleaseError("finished_at is in the future")
    promo = next((x for x in sorted(store.release_records("promotion"), key=lambda x: x["requested_at"], reverse=True)
                  if x["repo"] == body["repo"] and same_commit(x["commit"], commit) and x["stage"] == st["name"]), None)
    item = {"id": str(uuid.uuid4()), "repo": body["repo"], "commit": commit, "stage": st["name"], "status": outcome,
            "outcome": outcome, "environment": str(body.get("environment") or "")[:100] or None,
            "started_at": _iso(_dt(body.get("started_at")) or finished), "finished_at": _iso(finished),
            "artifact": str(body.get("artifact") or "")[:300] or None, "health": health,
            "rolled_back_to": str(body.get("rolled_back_to") or "")[:64] or None,
            "run_url": str(body.get("run_url") or "")[:500] or None, "note": note[:1000],
            "source": str(body.get("source") or "pipeline")[:40], "promotion_id": promo["id"] if promo else None,
            "hotfix": bool(promo and promo.get("hotfix")), "recorded_by": actor, "recorded_at": _iso(now())}
    rec = store.save_release_record("deployment", item, actor, f"release.deployment.{item['outcome']}")
    if promo:
        promo.setdefault("deployments", []).append({"id": item["id"], "outcome": item["outcome"], "at": item["finished_at"],
                                                    "environment": item["environment"]})
        _saved(store, promo, actor, "release.deployment.recorded")
    for hook in AFTER_DEPLOYMENT:
        try:
            hook(store, rec, actor)
        except Exception:  # noqa: BLE001 - an integration never changes the record
            import logging
            logging.getLogger("myelin.releases").exception("deployment hook failed for %s", rec.get("id"))
    return rec


def _health(h) -> dict:
    """Post-deploy verification result: overall status and the named checks behind it."""
    h = h if isinstance(h, dict) else {}
    checks = [{"name": str(c.get("name") or "check")[:100], "status": "pass" if c.get("status") == "pass" else "fail",
               "detail": str(c.get("detail") or "")[:300]} for c in (h.get("checks") or [])[:50] if isinstance(c, dict)]
    status = h.get("status") if h.get("status") in HEALTH else ("unhealthy" if any(c["status"] == "fail" for c in checks)
                                                                 else "healthy" if checks else "unknown")
    if status == "healthy" and any(c["status"] == "fail" for c in checks):
        status = "unhealthy"
    return {"status": status, "checks": checks}


def last_good(store, repo: str, stage_name: str = "production", exclude: str = "", environment: str = "") -> dict:
    """The version to roll back to: the most recent successful, healthy deployment of this repository to the stage
    (and environment, when given) that is not `exclude` (normally the commit that just failed)."""
    st = stage(store, stage_name)
    deps = sorted((d for d in store.release_records("deployment") if d["repo"] == repo and d["stage"] == st["name"]
                   and (not environment or d.get("environment") == environment)),
                  key=lambda d: d.get("finished_at") or "", reverse=True)
    current = deps[0] if deps else None
    good = next((d for d in deps if d["outcome"] == "success" and (d.get("health") or {}).get("status") != "unhealthy"
                 and not (exclude and same_commit(d["commit"], exclude))), None)
    if not good:
        raise ReleaseError(f"no earlier successful deployment of {repo} to {st['name']} is recorded"
                           + (f" in {environment}" if environment else "") + ": there is nothing to roll back to", 404)
    return {"repo": repo, "stage": st["name"], "environment": good.get("environment"), "commit": good["commit"],
            "artifact": good.get("artifact"), "deployed_at": good["finished_at"], "run_url": good.get("run_url"),
            "promotion_id": good.get("promotion_id"),
            "current": {"commit": current["commit"], "outcome": current["outcome"], "at": current["finished_at"]} if current else None}


def _first_seen(store, repo, commit):
    """When this commit first entered the pipeline: its earliest scan, quality upload or promotion request."""
    times = [_dt(s.get("started")) for s in store.pipelines() if s.get("repo") == repo and same_commit(s.get("commit"), commit)]
    times += [_dt(r["recorded_at"]) for r in store.release_records("quality") if r["repo"] == repo and same_commit(r["commit"], commit)]
    times += [_dt(p["requested_at"]) for p in store.release_records("promotion") if p["repo"] == repo and same_commit(p["commit"], commit)]
    times = [t for t in times if t]
    return min(times) if times else None


def _median(xs):
    xs = sorted(xs)
    if not xs:
        return None
    m = len(xs) // 2
    return xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2


def dora(store, days: int = 30, stage_name: str = "production", repo_prefix: str = "", repos=None) -> dict:
    """DORA's four keys for one stage over a window: deployment frequency, lead time for changes (first pipeline run
    of the commit to its successful deployment), change failure rate and time to restore (failed deployment to the
    next successful one of the same repository)."""
    days = max(1, min(int(days), 365))
    start = now() - timedelta(days=days)
    deps = [d for d in store.release_records("deployment") if d["stage"] == stage_name and (_dt(d["finished_at"]) or now()) >= start
            and d["repo"].startswith(repo_prefix or "") and (repos is None or d["repo"] in repos)]
    deps.sort(key=lambda d: d["finished_at"])
    ok = [d for d in deps if d["outcome"] == "success"]
    bad = [d for d in deps if d["outcome"] != "success"]
    lead = []
    for d in ok:
        first = _first_seen(store, d["repo"], d["commit"])
        if first:
            lead.append(max(0.0, ((_dt(d["finished_at"]) or now()) - first).total_seconds() / 3600))
    restore = []
    for d in bad:
        nxt = next((x for x in ok if x["repo"] == d["repo"] and x["finished_at"] > d["finished_at"]), None)
        if nxt:
            restore.append(((_dt(nxt["finished_at"]) or now()) - (_dt(d["finished_at"]) or now())).total_seconds() / 3600)
    per_day = len(ok) / days
    lt, tr = _median(lead), _median(restore)
    cfr = round(100 * len(bad) / len(deps), 1) if deps else None

    def band_freq(x):
        return "elite" if x >= 1 else "high" if x >= 1 / 7 else "medium" if x >= 1 / 30 else "low"

    def band_hours(x, elite, high, medium):
        return None if x is None else "elite" if x < elite else "high" if x < high else "medium" if x < medium else "low"
    return {"stage": stage_name, "days": days, "deployments": len(deps), "successful": len(ok), "failed": len(bad),
            "hotfixes": sum(1 for d in deps if d.get("hotfix")),
            "deployment_frequency": {"per_day": round(per_day, 3), "per_week": round(per_day * 7, 2),
                                     "band": band_freq(per_day) if deps else None},
            "lead_time_hours": {"median": None if lt is None else round(lt, 1), "samples": len(lead),
                                "band": band_hours(lt, 24, 24 * 7, 24 * 30)},
            "change_failure_rate": {"percent": cfr, "band": None if cfr is None else
                                    "elite" if cfr <= 5 else "high" if cfr <= 10 else "medium" if cfr <= 15 else "low"},
            "time_to_restore_hours": {"median": None if tr is None else round(tr, 1), "samples": len(restore),
                                      "band": band_hours(tr, 1, 24, 24 * 7)},
            "by_repo": _by_repo(deps)}


def _by_repo(deps):
    out = {}
    for d in deps:
        r = out.setdefault(d["repo"], {"repo": d["repo"], "deployments": 0, "failed": 0, "last": None})
        r["deployments"] += 1
        r["failed"] += d["outcome"] != "success"
        r["last"] = d["finished_at"]
    return sorted(out.values(), key=lambda r: -r["deployments"])[:50]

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
     "classification": {"required": False, "threat_model_for": ["high", "critical"], "max_age_days": 365},
     "manifest": {"required": False}, "database": {"required": False, "require_rollback": True, "require_tested": True},
     "rollout": {"type": "rolling", "steps": [], "analysis": {"provider": "none", "interval_seconds": 60, "queries": []}},
     "window": {"required": False, "max_hours": 24},
     "approvals": {"count": 1, "roles": list(APPROVER_ROLES), "mfa": False, "valid_days": 7, "mode": "people"},
     "hotfix": {"enabled": False, "approvals": {"count": 1, "roles": list(APPROVER_ROLES), "mfa": False, "valid_days": 1, "mode": "people"}}},
    {"name": "production", "label": "Production", "after": ["qa"],
     "security": {"scope": "all", "required_engines": ["sast", "sca", "secrets", "iac", "cicd", "supply"],
                  "allow_warn": False, "max_open": {"critical": 0, "high": 0}},
     "quality": {"required": True, "max_failed": 0, "min_coverage": 70, "max_age_days": 7},
     "dast": {"required": True, "max_open": {"critical": 0, "high": 0}, "max_age_days": 7},
     "pentest": {"required": True, "same_commit": False, "max_age_days": 365, "max_open": {"critical": 0, "high": 0}},
     "artifacts": {"required": False, "require_signature": False},
     "classification": {"required": False, "threat_model_for": ["high", "critical"], "max_age_days": 365},
     "manifest": {"required": False}, "database": {"required": False, "require_rollback": True, "require_tested": True},
     "rollout": {"type": "rolling", "steps": [], "analysis": {"provider": "none", "interval_seconds": 60, "queries": []}},
     "window": {"required": False, "max_hours": 24},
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
AFTER_EMERGENCY = []             # fn(store, emergency, actor) when break-glass access is granted or used
AFTER_OBSERVED = []              # fn(store, observed, actor) when a target is found to differ from what was approved and deployed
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
        for part in ("security", "quality", "dast", "pentest", "artifacts", "classification", "manifest", "database", "rollout", "window", "approvals", "hotfix"):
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
        mh = s["window"].get("max_hours")
        if not isinstance(mh, (int, float)) or isinstance(mh, bool) or not 1 <= mh <= 168:
            raise ReleaseError(f"{name}.window.max_hours must be 1–168")
        q = s["quality"]
        if q.get("min_coverage") is not None and not 0 <= float(q["min_coverage"]) <= 100:
            raise ReleaseError(f"{name}.quality.min_coverage must be 0–100")
        s["rollout"] = validate_rollout(s["rollout"], name)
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


# --------------------------------------------------------------------------- application classification (G0, plan)
CRITICALITY = ("low", "medium", "high", "critical")
DATA_CLASSES = ("public", "internal", "confidential", "restricted")


def record_classification(store, body: dict, actor: str) -> dict:
    """G0: what an application is worth and what data it handles, who owns it, and whether its threat model was reviewed.
    One current record per repository; earlier ones are kept as history."""
    repo = str(body.get("repo") or "").strip()
    if not repo:
        raise ReleaseError("repo is required")
    crit, data = str(body.get("criticality") or "").lower(), str(body.get("data_classification") or "").lower()
    if crit not in CRITICALITY:
        raise ReleaseError("criticality must be " + ", ".join(CRITICALITY))
    if data not in DATA_CLASSES:
        raise ReleaseError("data_classification must be " + ", ".join(DATA_CLASSES))
    owner = str(body.get("owner") or "").strip()[:200]
    if not owner:
        raise ReleaseError("an accountable application owner is required")
    tm = body.get("threat_model") or {}
    reviewed = _dt(tm.get("reviewed_at"))
    if tm.get("reviewed_at") and not reviewed:
        raise ReleaseError("threat_model.reviewed_at must be an ISO date")
    if reviewed and reviewed > now() + timedelta(days=1):
        raise ReleaseError("threat_model.reviewed_at is in the future")
    rec = {"id": str(uuid.uuid4()), "repo": repo, "criticality": crit, "data_classification": data, "owner": owner,
           "threat_model": {"url": str(tm.get("url") or "")[:500] or None, "reviewed_at": _iso(reviewed) if reviewed else None,
                            "reviewed_by": str(tm.get("reviewed_by") or "")[:200] or None},
           "notes": str(body.get("notes") or "")[:1000], "recorded_by": actor, "recorded_at": _iso(now()), "seq": 0}
    rec["seq"] = len([c for c in store.release_records("classification") if c["repo"] == repo]) + 1
    return store.save_release_record("classification", rec, actor, "release.classification.recorded")


def classification(store, repo: str) -> dict | None:
    cs = [c for c in store.release_records("classification") if c["repo"] == repo]
    return max(cs, key=lambda c: c.get("seq", 0)) if cs else None


def classification_check(store, repo: str, cfg: dict):
    c = classification(store, repo)
    if not c:
        return _check("classification", "Application classified (G0)", False,
                      "not classified: record its criticality, data classification, owner and threat model (`myelin classify`)")
    need_tm = c["criticality"] in (cfg.get("threat_model_for") or [])
    r, age = _dt((c.get("threat_model") or {}).get("reviewed_at")), cfg.get("max_age_days") or 365
    label = f"{c['criticality']} criticality · {c['data_classification']} data · owner {c['owner']}"
    if need_tm and not r:
        return _check("classification", "Application classified (G0)", False, label + " · a threat model review is required and none is recorded")
    if need_tm and r < now() - timedelta(days=age):
        return _check("classification", "Application classified (G0)", False, label + f" · the threat model was last reviewed {r.date()}, older than {age} days")
    return _check("classification", "Application classified (G0)", True, label + (f" · threat model reviewed {r.date()}" if r else ""))


# --------------------------------------------------------------------------- release manifest
MANIFEST_ROLES = ("application", "database", "infrastructure", "configuration", "other")
_ROLE_BY_KIND = {"dacpac": "database", "sql": "database", "iac": "infrastructure"}


def _canonical(obj) -> str:
    import json
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def manifest_hash(m: dict) -> str:
    """The identity of a release: the repository, commit, version and every item with its role and SHA-256. Nothing else
    (no times, no names of people), so the same build always has the same hash."""
    import hashlib
    body = {"repo": m["repo"], "commit": m["commit"], "version": m.get("version") or "",
            "items": [{"name": i["name"], "role": i["role"], "sha256": i["sha256"]} for i in sorted(m["items"], key=lambda i: i["name"])]}
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def _item(raw: dict, registered: dict) -> dict:
    name = str(raw.get("name") or "").strip()[:300]
    sha = str(raw.get("sha256") or raw.get("digest") or "").lower().removeprefix("sha256:")
    if not name:
        raise ReleaseError("every manifest item needs a name")
    if not _SHA.match(sha):
        raise ReleaseError(f"{name}: sha256 (or an image digest) must be 64 hex characters")
    kind = "image" if (raw.get("digest") and not raw.get("sha256")) else artifact_kind(name)
    role = str(raw.get("role") or _ROLE_BY_KIND.get(kind) or "application").lower()
    if role not in MANIFEST_ROLES:
        raise ReleaseError(f"{name}: role must be one of {', '.join(MANIFEST_ROLES)}")
    reg = registered.get(name)
    if reg and reg["sha256"] != sha:
        raise ReleaseError(f"{name} differs from what the pipeline registered for this commit "
                           f"(registered {reg['sha256'][:12]}, manifest {sha[:12]}): the file changed after the build", 409)
    return {"name": name, "kind": kind, "role": role, "sha256": sha,
            "signed": bool(reg and reg["signature"]["verified"]) if reg else bool(raw.get("signed")),
            "target": str(raw.get("target") or "")[:100] or None}


def manifests(store, repo: str, commit: str) -> list[dict]:
    return sorted((m for m in store.release_records("manifest") if m["repo"] == repo and same_commit(m["commit"], commit)),
                  key=lambda m: m.get("seq", 0))


def current_manifest(store, repo: str, commit: str) -> dict | None:
    ms = manifests(store, repo, commit)
    return ms[-1] if ms else None


def create_manifest(store, body: dict, actor: str) -> dict:
    """Seal what a release consists of: application, database and infrastructure artifacts with their digests. Items that
    were registered by the pipeline must match their registration. A different set for the same commit replaces the
    current manifest (the earlier one is kept as history) and invalidates approvals given to it."""
    repo, commit = body["repo"], body["commit"]
    if len(commit) < 7:
        raise ReleaseError("give the full commit SHA (at least 7 characters)")
    registered = {a["name"]: a for a in artifacts(store, repo, commit)}
    raw = list(body.get("items") or [])
    if body.get("include_registered", True):
        have = {str(i.get("name")) for i in raw}
        raw += [{"name": a["name"], "sha256": a["sha256"]} for a in registered.values() if a["name"] not in have]
    if not raw:
        raise ReleaseError("a manifest needs at least one item: register artifacts first or list them in items")
    if len(raw) > 500:
        raise ReleaseError("a manifest holds at most 500 items")
    items = [_item(r, registered) for r in raw]
    if len({i["name"] for i in items}) != len(items):
        raise ReleaseError("an item name appears twice in the manifest")
    m = {"id": str(uuid.uuid4()), "repo": repo, "commit": commit, "version": str(body.get("version") or "")[:100],
         "items": sorted(items, key=lambda i: i["name"]), "created_by": actor, "created_at": _iso(now()),
         "source": str(body.get("source") or "")[:200]}
    m["hash"] = manifest_hash(m)
    cur = current_manifest(store, repo, commit)
    if cur and cur["hash"] == m["hash"]:
        return cur
    m["seq"] = len(manifests(store, repo, commit)) + 1
    if cur:
        m["supersedes"] = cur["id"]
    return store.save_release_record("manifest", m, actor, "release.manifest.created")


def verify_manifest(store, repo: str, commit: str, items: list[dict], expected_hash: str = "") -> dict:
    """Run right before deploying: is exactly what is about to be deployed what was sealed, approved and tested?"""
    m = current_manifest(store, repo, commit)
    if not m:
        return {"ok": False, "reason": f"no manifest was sealed for {repo}@{commit[:12]}", "manifest": None, "mismatched": [], "missing": [], "unexpected": []}
    want = {i["name"]: i["sha256"] for i in m["items"]}
    got = {}
    for i in items or []:
        got[str(i.get("name"))] = str(i.get("sha256") or i.get("digest") or "").lower().removeprefix("sha256:")
    mismatched = [n for n in got if n in want and got[n] != want[n]]
    unexpected = [n for n in got if n not in want]
    missing = [n for n in want if n not in got] if items else []
    problems = []
    if expected_hash and expected_hash != m["hash"]:
        problems.append("the manifest was replaced after it was approved (hash differs)")
    if mismatched:
        problems.append("changed since the build: " + ", ".join(mismatched[:5]))
    if unexpected:
        problems.append("not part of the release: " + ", ".join(unexpected[:5]))
    if missing:
        problems.append("missing from the deployment: " + ", ".join(missing[:5]))
    return {"ok": not problems, "reason": "; ".join(problems) or f"matches manifest {m['hash'][:12]} ({len(want)} items)",
            "manifest": {"id": m["id"], "hash": m["hash"], "version": m.get("version")}, "mismatched": mismatched, "missing": missing,
            "unexpected": unexpected}


def binding_of(store, p: dict) -> str:
    """What an approval is bound to: the manifest, the change window and the targets. Change any and approvals no longer count."""
    import hashlib
    m = current_manifest(store, p["repo"], p["commit"])
    win = p.get("window") or {}
    return hashlib.sha256(_canonical({"manifest": m["hash"] if m else "", "start": win.get("start") or "", "end": win.get("end") or "",
                                      "targets": sorted(p.get("targets") or [])}).encode()).hexdigest()


def parse_window(body: dict) -> dict | None:
    s, e = body.get("window_start"), body.get("window_end")
    if not s and not e:
        return None
    a, b = _dt(s), _dt(e)
    if not a or not b or b <= a:
        raise ReleaseError("window_start and window_end must be ISO times, the end after the start")
    return {"start": _iso(a), "end": _iso(b)}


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
    # application classification
    if (st.get("classification") or {}).get("required"):
        out.append(classification_check(store, repo, st["classification"]))
    # release manifest
    if (st.get("manifest") or {}).get("required"):
        m = current_manifest(store, repo, commit)
        if not m:
            out.append(_check("manifest", "Release manifest sealed", False,
                              "no manifest for this commit: run `myelin manifest create` after the build"))
        else:
            roles = sorted({i["role"] for i in m["items"]})
            out.append(_check("manifest", "Release manifest sealed", True,
                              f"{m.get('version') or 'unversioned'} · {len(m['items'])} items ({', '.join(roles)}) · hash {m['hash'][:12]}"))
    # database migrations are reversible
    dbc = _db_check(store, repo, commit, st)
    if dbc:
        out.append(dbc)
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
    cur = p.get("binding")
    got_all = [a for a in p.get("approvals") or [] if a["decision"] == "approved"]
    stale = [a for a in got_all if a.get("binding") and cur and a["binding"] != cur]
    got = [a for a in got_all if a not in stale]
    people = [a for a in got if a.get("source") != "change" and (_dt(a["at"]) or now()) > fresh_at]
    cab = [a for a in got if a.get("source") == "change" and (_dt(a["at"]) or now()) > fresh_at]
    expired = len(got) - len(people) - len(cab)
    need = rules["count"] if mode in ("people", "both") else 0
    ok = len(people) >= need and (mode == "people" or bool(cab))
    parts = [f"{a['by']} ({a['at'][:16]})" for a in people] + [f"CAB: {a['by']} on change {a.get('change_id', '')} ({a['at'][:16]})" for a in cab]
    waiting = [] if ok else ([f"{need - len(people)} more approver(s)"] if len(people) < need else []) + \
        (["the change request's CAB approval"] if mode != "people" and not cab else [])
    detail = (", ".join(parts) or "none yet") + (f" · {expired} expired" if expired else "") + \
        (f" · {len(stale)} no longer count: the artifacts, change window or targets changed after they approved" if stale else "") + \
        (" · waiting for " + " and ".join(waiting) if waiting else "")
    label = {"people": f"{need} approval(s)" if need else "No approval required",
             "change": "Change request approved (CAB)", "both": f"{need} approval(s) and CAB approval"}[mode]
    if p.get("hotfix"):
        label = "Hotfix: " + label
    return _check("approvals", label, ok, detail, pending=True)


def _window_check(p, st):
    if not (st.get("window") or {}).get("required") or p.get("hotfix"):
        return None
    w = p.get("window")
    if not w:
        return _check("window", "Change window", False, "no change window set: give window_start and window_end when requesting the promotion")
    end = _dt(w["end"])
    if end <= now():
        return _check("window", "Change window", False, f"the window ended {w['end'][:16]}: request a new one")
    return _check("window", "Change window", True, f"{w['start'][:16]} to {w['end'][:16]} UTC")


def in_window(p, st) -> tuple[bool, str]:
    if not (st.get("window") or {}).get("required") or p.get("hotfix"):
        return True, ""
    w = p.get("window")
    if not w:
        return False, "no change window"
    a, b, t = _dt(w["start"]), _dt(w["end"]), now()
    if t < a:
        return False, f"the change window opens {w['start'][:16]} UTC"
    if t > b:
        return False, f"the change window closed {w['end'][:16]} UTC"
    return True, ""


# --------------------------------------------------------------------------- freeze / blackout calendar (organisation-wide)
FREEZE_ID = "freeze"                     # singleton release record holding the organisation's freeze windows
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def freeze_windows(store) -> list[dict]:
    """The organisation's change-freeze (blackout) windows. Deploys are blocked while one is in effect, except hotfixes
    and break-glass. Two kinds: a fixed date range (start/end, UTC ISO) or a weekly recurrence (days + from/to, UTC)."""
    rec = next((r for r in store.release_records("freeze") if r["id"] == FREEZE_ID), None)
    return (rec or {}).get("windows", [])


def validate_freeze(windows) -> list[dict]:
    if not isinstance(windows, list):
        raise ReleaseError("freeze windows must be a list")
    if len(windows) > 100:
        raise ReleaseError("at most 100 freeze windows")
    out = []
    for raw in windows:
        if not isinstance(raw, dict):
            raise ReleaseError("each freeze window is an object")
        name = str(raw.get("name") or "").strip()[:120]
        reason = str(raw.get("reason") or "").strip()[:300]
        stages_only = [str(s).strip().lower()[:40] for s in (raw.get("stages") or []) if str(s).strip()][:20]
        w = {"name": name or "Change freeze", "reason": reason, "stages": stages_only}
        if raw.get("days") or raw.get("from") or raw.get("to"):      # weekly recurrence
            days = [str(d).strip().lower()[:3] for d in (raw.get("days") or [])]
            if not days or set(days) - set(WEEKDAYS):
                raise ReleaseError(f"freeze window '{w['name']}': days must be any of {', '.join(WEEKDAYS)}")
            if not (_HHMM.match(str(raw.get("from") or "")) and _HHMM.match(str(raw.get("to") or ""))):
                raise ReleaseError(f"freeze window '{w['name']}': from and to must be HH:MM (UTC, 24h)")
            w.update(kind="weekly", days=sorted(set(days), key=WEEKDAYS.index), **{"from": raw["from"], "to": raw["to"]})
        else:                                                        # fixed date range
            a, b = _dt(raw.get("start")), _dt(raw.get("end"))
            if not a or not b:
                raise ReleaseError(f"freeze window '{w['name']}': give start and end (UTC) or days + from/to")
            if b <= a:
                raise ReleaseError(f"freeze window '{w['name']}': end must be after start")
            w.update(kind="range", start=_iso(a), end=_iso(b))
        out.append(w)
    return out


def save_freeze(store, windows, actor: str) -> dict:
    rec = {"id": FREEZE_ID, "windows": validate_freeze(windows)}
    saved = store.save_release_record("freeze", rec, actor, "release.freeze.set")
    return {"windows": saved["windows"]}


def _window_active(w: dict, t: datetime) -> bool:
    if w.get("kind") == "range":
        return (_dt(w["start"]) or t) <= t <= (_dt(w["end"]) or t)
    if w.get("kind") == "weekly":
        if WEEKDAYS[t.weekday()] not in (w.get("days") or []):
            return False
        hhmm = t.strftime("%H:%M")
        lo, hi = w["from"], w["to"]
        return lo <= hhmm < hi if lo <= hi else (hhmm >= lo or hhmm < hi)   # hi<lo means the window crosses midnight
    return False


def active_freeze(store, stage_name: str = "", at: datetime | None = None) -> dict | None:
    """The freeze window in effect now (for this stage, if named), or None."""
    t = at or now()
    for w in freeze_windows(store):
        if w.get("stages") and stage_name and stage_name not in w["stages"]:
            continue
        if _window_active(w, t):
            return w
    return None


def _freeze_check(store, p, st):
    """A fail here blocks the promotion while a freeze is on; hotfixes bypass it and break-glass waives it."""
    if p.get("hotfix"):
        return None
    w = active_freeze(store, st["name"])
    if not w:
        return None
    when = (f"until {w['end'][:16]} UTC" if w.get("kind") == "range"
            else f"{', '.join(d.title() for d in w['days'])} {w['from']}–{w['to']} UTC")
    detail = f"'{w['name']}' in effect ({when})" + (f": {w['reason']}" if w.get("reason") else "")
    return _check("freeze", "Change freeze", False, detail + " · use the hotfix route or break-glass for an incident")


# --------------------------------------------------------------------------- standard (pre-approved) changes
STD_CHANGE_ID = "standard_change"        # singleton release record holding the pre-approved standard-change catalogue


def standard_changes(store) -> list[dict]:
    """Pre-approved standard-change templates. A promotion that matches one, and whose every automated check passes,
    is approved without going to the CAB — the ITIL 'standard change' for low-risk, well-understood deployments."""
    rec = next((r for r in store.release_records("standard_change") if r["id"] == STD_CHANGE_ID), None)
    return (rec or {}).get("templates", [])


def validate_standard_changes(templates) -> list[dict]:
    if not isinstance(templates, list):
        raise ReleaseError("standard-change templates must be a list")
    if len(templates) > 100:
        raise ReleaseError("at most 100 standard-change templates")
    out, names = [], set()
    for raw in templates:
        if not isinstance(raw, dict):
            raise ReleaseError("each standard-change template is an object")
        name = str(raw.get("name") or "").strip()[:120]
        if not name:
            raise ReleaseError("every standard-change template needs a name")
        if name.lower() in names:
            raise ReleaseError(f"standard-change template '{name}' is listed twice")
        names.add(name.lower())
        repos = [str(x).strip()[:200] for x in (raw.get("repos") or []) if str(x).strip()][:100]
        stages_ = [str(x).strip().lower()[:40] for x in (raw.get("stages") or []) if str(x).strip()][:20]
        mo = raw.get("max_open") or {}
        if set(mo) - set(SEVERITIES) or any(v is not None and (not isinstance(v, int) or v < 0) for v in mo.values()):
            raise ReleaseError(f"standard-change '{name}': max_open takes critical/high/medium/low with whole numbers")
        out.append({"name": name, "repos": repos, "stages": stages_, "max_open": mo,
                    "environments": [str(x).strip()[:100] for x in (raw.get("environments") or []) if str(x).strip()][:50],
                    "note": str(raw.get("note") or "").strip()[:300]})
    return out


def save_standard_changes(store, templates, actor: str) -> dict:
    rec = {"id": STD_CHANGE_ID, "templates": validate_standard_changes(templates)}
    saved = store.save_release_record("standard_change", rec, actor, "release.standard_change.set")
    return {"templates": saved["templates"]}


def _glob_match(patterns, value) -> bool:
    import fnmatch
    return (not patterns) or any(fnmatch.fnmatch(value, p) for p in patterns)


def match_standard_change(store, p, st, non_approval_checks) -> dict | None:
    """The standard-change template that pre-approves this promotion, or None. A match requires: the stage takes CAB
    approval, it is not a hotfix, the repo and stage match the template, every automated check passes, and the repo's
    open findings are within the template's limits."""
    mode = (approval_rules(p, st).get("mode") or "people")
    if mode == "people" or p.get("hotfix"):
        return None
    if any(c["status"] != "pass" for c in non_approval_checks):
        return None
    for tpl in standard_changes(store):
        if not _glob_match(tpl.get("repos"), p["repo"]):
            continue
        if tpl.get("stages") and st["name"] not in tpl["stages"]:
            continue
        if tpl.get("max_open"):
            counts = {k: 0 for k in SEVERITIES}
            for f in store.findings():
                if f.get("repo") == p["repo"] and f.get("status") == "open" and f.get("engine") != "meta" and f.get("severity") in counts:
                    counts[f["severity"]] += 1
            if _over(counts, tpl["max_open"]):
                continue
        return tpl
    return None


def _auto_standard_change(store, p, st, non_approval_checks) -> None:
    """If a standard-change template pre-approves this promotion, record the CAB-equivalent approval so it is approved
    without the change advisory board. Idempotent: it refreshes the approval when the release changes (new binding)."""
    cur = p.get("binding")
    fresh = [a for a in p.get("approvals") or [] if a.get("source") == "change" and a.get("standard")
             and (not a.get("binding") or a["binding"] == cur)]
    if fresh:
        p["standard_change"] = {"name": fresh[0].get("by", "").removeprefix("standard-change:"), "at": fresh[0]["at"]}
        return
    tpl = match_standard_change(store, p, st, non_approval_checks)
    if not tpl:
        p.pop("standard_change", None)
        return
    p.setdefault("approvals", []).append({"decision": "approved", "source": "change", "standard": True,
                                          "by": "standard-change:" + tpl["name"], "change_id": "STD:" + tpl["name"],
                                          "at": _iso(now()), "binding": cur, "note": tpl.get("note") or "pre-approved standard change"})
    p["standard_change"] = {"name": tpl["name"], "at": _iso(now())}


# --------------------------------------------------------------------------- database migrations (expand-contract rollback)
MIGRATION_PHASES = ("expand", "contract", "")


def _migration_id(repo: str, commit: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"migration:{repo}:{commit.lower()}"))


def record_migrations(store, body: dict, actor: str) -> dict:
    """Register the database migrations in a build and, for each, its rollback (down) migration and whether that
    rollback has been tested. This is what lets a failed release's schema changes be reverted automatically."""
    repo, commit = str(body.get("repo") or "").strip(), str(body.get("commit") or "").strip()
    if not repo or len(commit) < 7:
        raise ReleaseError("repo and the full commit SHA are required")
    raw_items = body.get("items") or body.get("migrations") or []
    if not isinstance(raw_items, list) or not raw_items:
        raise ReleaseError("at least one migration is required")
    items = []
    for i, raw in enumerate(raw_items[:200]):
        if not isinstance(raw, dict) or not str(raw.get("name") or "").strip():
            raise ReleaseError("every migration needs a name")
        phase = str(raw.get("phase") or "").strip().lower()
        if phase not in MIGRATION_PHASES:
            raise ReleaseError(f"{raw['name']}: phase must be expand, contract or empty")
        down = str(raw.get("down") or "").strip()
        items.append({"order": i, "name": str(raw["name"]).strip()[:200], "up": str(raw.get("up") or "").strip()[:300],
                      "down": down[:500], "reversible": bool(down) or bool(raw.get("reversible")),
                      "tested": bool(raw.get("tested")), "phase": phase})
    rec = {"id": _migration_id(repo, commit), "repo": repo, "commit": commit, "items": items,
           "registered_by": actor, "registered_at": _iso(now())}
    saved = store.save_release_record("migration", rec, actor, "release.migrations.registered")
    return saved


def migrations_for(store, repo: str, commit: str) -> dict | None:
    mid = _migration_id(repo, commit)
    return next((m for m in store.release_records("migration") if m["id"] == mid), None)


def db_rollback_plan(store, repo: str, commit: str) -> dict:
    """The ordered steps to revert a build's database changes: its down-migrations in reverse order (contract before
    expand). Fails if any migration has no registered rollback."""
    m = migrations_for(store, repo, commit)
    if not m or not m["items"]:
        raise ReleaseError(f"no database migrations registered for {repo}@{commit[:12]}: nothing to roll back", 404)
    missing = [i["name"] for i in m["items"] if not i["down"]]
    if missing:
        raise ReleaseError("these migrations have no registered rollback (down) and cannot be auto-reverted: "
                           + ", ".join(missing[:10]), 409)
    steps = sorted(m["items"], key=lambda i: i["order"], reverse=True)   # reverse of apply order
    return {"repo": repo, "commit": commit, "steps": [{"name": s["name"], "down": s["down"], "phase": s["phase"],
                                                       "tested": s["tested"]} for s in steps],
            "untested": [s["name"] for s in steps if not s["tested"]]}


def _db_check(store, repo: str, commit: str, st: dict):
    """When a stage requires it, every database change in the build must have a rollback (down) migration registered,
    and — if require_tested — that rollback must have been tested in a lower environment."""
    cfg = st.get("database") or {}
    if not cfg.get("required"):
        return None
    m = migrations_for(store, repo, commit)
    manifest = current_manifest(store, repo, commit)
    db_items = [i for i in (manifest or {}).get("items", []) if i.get("role") == "database"] if manifest else []
    if not m or not m["items"]:
        if db_items:
            return _check("database", "Database changes are reversible", False,
                          f"the manifest lists {len(db_items)} database item(s) but no migrations are registered: "
                          "run `myelin db register` with each migration's rollback")
        return _check("database", "Database changes are reversible", True, "no database migrations in this build")
    no_down = [i["name"] for i in m["items"] if not i["down"]]
    untested = [i["name"] for i in m["items"] if cfg.get("require_tested") and i["down"] and not i["tested"]]
    ok = not no_down and not untested
    detail = f"{len(m['items'])} migration(s)"
    if ok:
        detail += " · all reversible" + (" and tested" if cfg.get("require_tested") else "")
    else:
        if no_down:
            detail += " · no rollback: " + ", ".join(no_down[:5])
        if untested:
            detail += " · rollback not tested: " + ", ".join(untested[:5])
    return _check("database", "Database changes are reversible", ok, detail)


# --------------------------------------------------------------------------- progressive delivery (canary / blue-green)
ROLLOUT_TYPES = ("rolling", "canary", "bluegreen")
METRIC_PROVIDERS = ("none", "prometheus")


def validate_rollout(r, stage_name: str = "") -> dict:
    """Normalise a stage's rollout strategy: canary steps (weight + pause) and the metric analysis that aborts a bad
    rollout automatically."""
    r = r if isinstance(r, dict) else {}
    typ = str(r.get("type") or "rolling").lower()
    if typ not in ROLLOUT_TYPES:
        raise ReleaseError(f"{stage_name}.rollout.type must be one of {', '.join(ROLLOUT_TYPES)}")
    steps = []
    last_w = 0
    for raw in (r.get("steps") or [])[:20]:
        if not isinstance(raw, dict):
            raise ReleaseError(f"{stage_name}.rollout.steps items are objects with weight and pause_seconds")
        w = raw.get("weight")
        if not isinstance(w, int) or isinstance(w, bool) or not 1 <= w <= 100:
            raise ReleaseError(f"{stage_name}.rollout step weight must be a whole number 1–100")
        if w <= last_w:
            raise ReleaseError(f"{stage_name}.rollout step weights must increase (got {w} after {last_w})")
        ps = raw.get("pause_seconds", 60)
        if not isinstance(ps, int) or isinstance(ps, bool) or not 0 <= ps <= 86400:
            raise ReleaseError(f"{stage_name}.rollout step pause_seconds must be 0–86400")
        steps.append({"weight": w, "pause_seconds": ps})
        last_w = w
    if typ == "canary" and not steps:
        raise ReleaseError(f"{stage_name}.rollout: a canary needs at least one step (weight + pause_seconds)")
    an = r.get("analysis") if isinstance(r.get("analysis"), dict) else {}
    provider = str(an.get("provider") or "none").lower()
    if provider not in METRIC_PROVIDERS:
        raise ReleaseError(f"{stage_name}.rollout.analysis.provider must be one of {', '.join(METRIC_PROVIDERS)}")
    interval = an.get("interval_seconds", 60)
    if not isinstance(interval, int) or isinstance(interval, bool) or not 5 <= interval <= 3600:
        raise ReleaseError(f"{stage_name}.rollout.analysis.interval_seconds must be 5–3600")
    queries = []
    for raw in (an.get("queries") or [])[:20]:
        name = str((raw or {}).get("name") or "").strip()[:80]
        query = str((raw or {}).get("query") or "").strip()[:2000]
        if not name or not query:
            raise ReleaseError(f"{stage_name}.rollout.analysis.queries need a name and a query")
        has_max, has_min = "max" in raw and raw["max"] is not None, "min" in raw and raw["min"] is not None
        if not (has_max or has_min):
            raise ReleaseError(f"analysis query '{name}' needs a max (ceiling) or min (floor) threshold")
        q = {"name": name, "query": query}
        if has_max:
            q["max"] = float(raw["max"])
        if has_min:
            q["min"] = float(raw["min"])
        queries.append(q)
    if provider == "prometheus" and not queries:
        raise ReleaseError(f"{stage_name}.rollout.analysis: prometheus needs at least one query")
    return {"type": typ, "steps": steps, "analysis": {"provider": provider, "interval_seconds": interval,
                                                      "address": str(an.get("address") or "")[:300], "queries": queries}}


def rollout_plan(store, stage_name: str) -> dict:
    """The rollout strategy for a stage, with the canary steps a deploy should walk through."""
    st = stage(store, stage_name)
    r = st.get("rollout") or {}
    return {"stage": st["name"], "type": r.get("type", "rolling"), "steps": r.get("steps", []),
            "analysis": r.get("analysis", {"provider": "none", "queries": []})}


def analyze_rollout(analysis: dict, measured: dict) -> dict:
    """Compare measured metric values against the analysis thresholds. Fails closed: a metric with no measurement is a
    fail, so a scrape error aborts the rollout rather than letting a bad version through."""
    checks = []
    for q in (analysis or {}).get("queries", []):
        name = q["name"]
        val = measured.get(name)
        if val is None:
            checks.append({"name": name, "ok": False, "value": None, "detail": "no measurement (failing closed)"})
            continue
        try:
            v = float(val)
        except (TypeError, ValueError):
            checks.append({"name": name, "ok": False, "value": val, "detail": "measurement is not a number"})
            continue
        ok, why = True, []
        if "max" in q and v > q["max"]:
            ok = False
            why.append(f"{v:g} > max {q['max']:g}")
        if "min" in q and v < q["min"]:
            ok = False
            why.append(f"{v:g} < min {q['min']:g}")
        bound = (f"max {q['max']:g}" if "max" in q else "") + (" / " if "max" in q and "min" in q else "") + (f"min {q['min']:g}" if "min" in q else "")
        checks.append({"name": name, "ok": ok, "value": v, "detail": "; ".join(why) or f"{v:g} within {bound}"})
    return {"ok": all(c["ok"] for c in checks), "checks": checks}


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
    win = parse_window(body)
    if win:
        mh = float((st.get("window") or {}).get("max_hours") or 24)
        if (_dt(win["end"]) - _dt(win["start"])).total_seconds() > mh * 3600:
            raise ReleaseError(f"the change window for {st['label']} may be at most {mh:g} hours long")
        p["window"] = win
    if body.get("targets") is not None:
        tg = body["targets"]
        if not isinstance(tg, list) or len(tg) > 50 or any(not isinstance(x, str) or not x.strip() or len(x) > 100 for x in tg):
            raise ReleaseError("targets is a list of up to 50 names, for example prod-azure or prod-iis")
        p["targets"] = sorted({x.strip() for x in tg})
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
    p["binding"] = binding_of(store, p)
    m = current_manifest(store, p["repo"], p["commit"])
    p["manifest"] = {"id": m["id"], "hash": m["hash"], "version": m.get("version"),
                     "items": [{"name": i["name"], "role": i["role"], "sha256": i["sha256"][:16]} for i in m["items"][:60]]} if m else None
    wc = _window_check(p, st)
    if wc:
        checks.append(wc)
    fc = _freeze_check(store, p, st)
    if fc:
        checks.append(fc)
    _auto_standard_change(store, p, st, checks)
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
    now_binding = binding_of(store, p)
    if decision == "approved" and p.get("binding") and p["binding"] != now_binding:
        raise ReleaseError("the release changed (artifacts, change window or targets) since this page was evaluated: "
                           "re-evaluate and review it again before approving", 409)
    p.setdefault("approvals", []).append({"by": actor, "decision": decision, "note": note[:1000], "at": _iso(now()),
                                          "binding": now_binding})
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
    if any(a.get("source") == "change" and a.get("change_id") == str(change_id)[:100] and a["decision"] == decision for a in p.get("approvals") or []):
        return p                                   # the same decision again (a retry or a replay) changes nothing
    ch = p.get("change") or {}
    if decision == "approved" and ch.get("binding") and ch["binding"] != binding_of(store, p):
        raise ReleaseError("this change request was raised for an earlier version of the release (artifacts, window or targets "
                           "changed); a new change request is needed", 409)
    p.setdefault("approvals", []).append({"by": approver, "decision": decision, "note": str(note or "")[:1000], "at": _iso(now()),
                                          "source": "change", "change_id": str(change_id)[:100],
                                          "binding": ch.get("binding") or p.get("binding")})
    if decision == "rejected":
        p["status"], p["rejected_by"] = "rejected", f"CAB ({approver})"
        return _saved(store, p, actor, "release.change.rejected")
    return refresh(store, p, actor, security_gate=security_gate, event="release.change.approved")


def gate(store, repo: str, commit: str, stage_name: str, actor: str, *, security_gate, record: bool = True,
         manifest_hash_seen: str = "", items: list | None = None) -> dict:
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
    if p["status"] == "approved":
        ok, why = in_window(p, st)
        if not ok:
            return {"decision": "block", "stage": st["name"], "promotion_id": p["id"], "status": p["status"], "reason": why, "checks": p["checks"]}
        if manifest_hash_seen or items:
            v = verify_manifest(store, repo, commit, items or [], manifest_hash_seen)
            if not v["ok"]:
                return {"decision": "block", "stage": st["name"], "promotion_id": p["id"], "status": p["status"],
                        "reason": "release manifest: " + v["reason"], "checks": p["checks"]}
        elif (st.get("manifest") or {}).get("required"):
            pass                                   # the sealed manifest was checked above; the pipeline may also pass what it will deploy
    em = None
    if p["status"] != "approved":
        em = active_emergency(store, repo, commit, st["name"])
        if em and all(c["status"] == "pass" or c["id"] in EMERGENCY_WAIVES for c in p["checks"]):
            p["emergency"] = {"id": em["id"], "incident": em["incident"], "granted_by": em["granted_by"], "review_due": em["review"]["due"]}
            p["status"] = "approved"
        else:
            em = None
    if p["status"] != "approved":
        failing = [c["label"] + ": " + c["detail"] for c in p["checks"] if c["status"] != "pass"]
        return {"decision": "block", "stage": st["name"], "promotion_id": p["id"], "status": p["status"],
                "reason": "; ".join(failing) or p["status"], "checks": p["checks"]}
    if record:
        p["status"], p["promoted_at"], p["promoted_by"] = "promoted", _iso(now()), actor
        p = _saved(store, p, actor, "release.promoted" if not em else "release.promoted.emergency")
    if em and record:
        em["status"], em["used_at"] = "used", _iso(now())
        store.save_release_record("emergency", em, actor, "release.emergency.used")
        for h in list(AFTER_EMERGENCY):
            try:
                h(store, em, actor)
            except Exception:
                pass
    return {"decision": "allow", "stage": st["name"], "promotion_id": p["id"], "status": p["status"], "checks": p["checks"],
            **({"emergency": p["emergency"]} if em else {})}


# --------------------------------------------------------------------------- emergency (break-glass) release
EMERGENCY_WAIVES = ("approvals", "window", "freeze", "classification")  # everything about people and timing; never the security evidence
EMERGENCY_MAX_HOURS = 4


def record_emergency(store, body: dict, actor: str) -> dict:
    """Break-glass: a named person lets one commit go to one stage without its approvals or change window, for a short time.
    The security checks, signatures and manifest still apply. The use is audited, alerted, and needs a review afterwards."""
    repo, commit, st_name = str(body.get("repo") or "").strip(), str(body.get("commit") or "").strip(), str(body.get("stage") or "").strip()
    if not (repo and commit and st_name):
        raise ReleaseError("repo, commit and stage are required")
    st = stage(store, st_name)
    reason, incident = str(body.get("reason") or "").strip(), str(body.get("incident") or "").strip()
    if len(reason) < 15:
        raise ReleaseError("say why this cannot wait for the normal approvals (at least a sentence)")
    if not incident:
        raise ReleaseError("an incident or ticket reference is required")
    try:
        hours = float(body.get("hours") or 2)
    except (TypeError, ValueError):
        raise ReleaseError("hours must be a number") from None
    if not 0 < hours <= EMERGENCY_MAX_HOURS:
        raise ReleaseError(f"emergency access lasts at most {EMERGENCY_MAX_HOURS} hours")
    rec = {"id": str(uuid.uuid4()), "repo": repo, "commit": commit, "stage": st["name"], "stage_label": st["label"], "reason": reason[:500],
           "incident": incident[:200], "granted_by": actor, "granted_at": _iso(now()), "expires_at": _iso(now() + timedelta(hours=hours)),
           "status": "active", "used_at": None, "review": {"due": _iso(now() + timedelta(days=3)), "done_by": None, "done_at": None, "notes": None}}
    rec = store.save_release_record("emergency", rec, actor, "release.emergency.granted")
    for h in list(AFTER_EMERGENCY):
        try:
            h(store, rec, actor)
        except Exception:                                      # an alert failing must never stop the grant
            pass
    return rec


def active_emergency(store, repo: str, commit: str, stage_name: str):
    for e in store.release_records("emergency"):
        if e["repo"] == repo and e["stage"] == stage_name and same_commit(e["commit"], commit) and e["status"] == "active" \
                and (_dt(e["expires_at"]) or now()) > now():
            return e
    return None


def review_emergency(store, emergency_id: str, notes: str, actor: str) -> dict:
    """The afterwards review. It must be someone other than the person who granted the access."""
    e = next((x for x in store.release_records("emergency") if x["id"] == emergency_id), None)
    if not e:
        raise ReleaseError("emergency access record not found", 404)
    if actor == e["granted_by"]:
        raise ReleaseError("the review must be done by someone other than the person who granted the access", 409)
    if len(str(notes or "").strip()) < 15:
        raise ReleaseError("write what happened and what changes (at least a sentence)")
    e["review"] = {**e["review"], "done_by": actor, "done_at": _iso(now()), "notes": str(notes).strip()[:2000]}
    return store.save_release_record("emergency", e, actor, "release.emergency.reviewed")


def emergency_report(store) -> dict:
    items = sorted(store.release_records("emergency"), key=lambda e: e["granted_at"], reverse=True)
    for e in items:
        if e["status"] == "active" and (_dt(e["expires_at"]) or now()) <= now():
            e["status"] = "expired" if not e.get("used_at") else "used"
        e["overdue"] = not e["review"]["done_at"] and (_dt(e["review"]["due"]) or now()) < now() and bool(e.get("used_at"))
    return {"items": items, "open_reviews": sum(1 for e in items if e.get("used_at") and not e["review"]["done_at"]),
            "overdue": sum(1 for e in items if e["overdue"])}


# --------------------------------------------------------------------------- drift and unauthorised changes
DRIFT_STATES = ("in_sync", "drift", "unauthorised", "unknown")


def _last_good_deployment(store, repo: str, environment: str, stage_name: str = ""):
    ds = [d for d in store.release_records("deployment") if d["repo"] == repo and d["outcome"] == "success"
          and (d.get("health") or {}).get("status") != "unhealthy"
          and (not environment or d.get("environment") == environment) and (not stage_name or d["stage"] == stage_name)]
    return max(ds, key=lambda d: d.get("finished_at") or "") if ds else None


def _was_approved(store, repo: str, commit: str, stage_name: str = "") -> bool:
    return any(x["repo"] == repo and same_commit(x["commit"], commit) and x["status"] == "promoted" and (not stage_name or x["stage"] == stage_name)
               for x in store.release_records("promotion"))


def reconcile(store, o: dict) -> dict:
    """Compare what is actually running on a target with what was approved and deployed there. Returns status and reason:
    in_sync; drift (a deployment that was not reported, or files changed since the deployment); unauthorised (something
    was deployed that never went through the gate); unknown (nothing recorded for this target)."""
    repo, env, st_name = o["repo"], o.get("environment") or "", o.get("stage") or ""
    last = _last_good_deployment(store, repo, env, st_name)
    commit = o.get("commit") or ""
    if not last:
        if commit and _was_approved(store, repo, commit, st_name):
            return {"status": "unknown", "reason": f"{commit[:12]} was approved, but no successful deployment to {env or 'this target'} was reported"}
        if commit or o.get("tree_hash") or o.get("items"):
            return {"status": "unauthorised", "reason": f"something is running on {env or 'this target'} and no approved deployment is recorded for it"}
        return {"status": "unknown", "reason": "nothing was reported as running"}
    if commit and not same_commit(commit, last["commit"]):
        if _was_approved(store, repo, commit, last["stage"]):
            return {"status": "drift", "reason": f"running {commit[:12]}, last recorded deployment is {last['commit'][:12]}: a deployment was not reported"}
        return {"status": "unauthorised", "reason": f"running {commit[:12]}, which never passed the {last['stage']} gate (last approved deployment: {last['commit'][:12]})"}
    if o.get("items"):
        v = verify_manifest(store, repo, last["commit"], o["items"])
        if not v["ok"] and (v["mismatched"] or v["unexpected"]):
            return {"status": "drift", "reason": "files differ from the approved release: " + v["reason"]}
    if o.get("tree_hash") and last.get("tree_hash") and o["tree_hash"] != last["tree_hash"]:
        return {"status": "drift", "reason": "the deployed files changed after the deployment was recorded (manual change)"}
    if not (commit or o.get("items") or o.get("tree_hash")):
        return {"status": "unknown", "reason": "nothing was reported as running"}
    return {"status": "in_sync", "reason": f"matches the last approved deployment ({last['commit'][:12]}, {str(last['finished_at'])[:16]})"}


def record_observed(store, body: dict, actor: str) -> dict:
    """What is really running on a target, reported by an inventory job, a pipeline step or a script on the server."""
    repo, env = str(body.get("repo") or "").strip(), str(body.get("environment") or "").strip()
    if not repo or not env:
        raise ReleaseError("repo and environment are required")
    tree = str(body.get("tree_hash") or "").lower()
    if tree and not _SHA.match(tree):
        raise ReleaseError("tree_hash must be a 64-character SHA-256")
    items = [{"name": str(i["name"])[:300], "sha256": str(i["sha256"]).lower().removeprefix("sha256:")} for i in (body.get("items") or [])[:500]
             if isinstance(i, dict) and i.get("name") and i.get("sha256")]
    oid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"observed:{repo}:{env}"))
    prev = next((x for x in store.release_records("observed") if x["id"] == oid), None)
    o = {"id": oid, "repo": repo, "environment": env, "stage": str(body.get("stage") or "")[:40], "commit": str(body.get("commit") or "")[:64],
         "tree_hash": tree or None, "items": items, "source": str(body.get("source") or "")[:200], "observed_at": _iso(_dt(body.get("observed_at")) or now()),
         "recorded_by": actor}
    o.update(reconcile(store, o))
    o["checked_at"] = _iso(now())
    o["since"] = prev["since"] if prev and prev.get("status") == o["status"] and prev.get("since") else _iso(now())
    new_problem = o["status"] in ("drift", "unauthorised") and not (prev and prev.get("status") == o["status"] and prev.get("reason") == o["reason"])
    o = store.save_release_record("observed", o, actor, f"release.observed.{o['status']}")
    if new_problem:
        try:
            store.audit_event("release.drift.detected", actor, f"{repo} on {env}: {o['status']}: {o['reason']}")
        except Exception:  # noqa: BLE001
            pass
        for hook in AFTER_OBSERVED:
            try:
                hook(store, o, actor)
            except Exception:  # noqa: BLE001 - an alert never changes the record
                import logging
                logging.getLogger("myelin.releases").exception("observed hook failed for %s", o.get("id"))
    return o


def drift_report(store, days: int = 30) -> dict:
    rows = sorted(store.release_records("observed"), key=lambda o: (o["repo"], o["environment"]))
    counts = {k: sum(1 for o in rows if o["status"] == k) for k in DRIFT_STATES}
    stale = [o for o in rows if (_dt(o["observed_at"]) or now()) < now() - timedelta(days=2)]
    return {"items": rows, "counts": counts, "stale": [f"{o['repo']}@{o['environment']}" for o in stale]}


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
            "tree_hash": str(body.get("tree_hash") or "").lower()[:64] or None,
            "run_url": str(body.get("run_url") or "")[:500] or None, "note": note[:1000],
            "source": str(body.get("source") or "pipeline")[:40], "promotion_id": promo["id"] if promo else None,
            "hotfix": bool(promo and promo.get("hotfix")), "recorded_by": actor, "recorded_at": _iso(now())}
    rec = store.save_release_record("deployment", item, actor, f"release.deployment.{item['outcome']}")
    if promo:
        promo.setdefault("deployments", []).append({"id": item["id"], "outcome": item["outcome"], "at": item["finished_at"],
                                                    "environment": item["environment"]})
        promo["rollout"] = rollout(promo)
        _saved(store, promo, actor, "release.deployment.recorded")
    for hook in AFTER_DEPLOYMENT:
        try:
            hook(store, rec, actor)
        except Exception:  # noqa: BLE001 - an integration never changes the record
            import logging
            logging.getLogger("myelin.releases").exception("deployment hook failed for %s", rec.get("id"))
    return rec


def rollout(p: dict) -> dict:
    """Where a release stands on each target it must reach, from the deployments reported so far: the latest report per
    target decides. A change request may close only when every target is deployed and healthy."""
    latest = {}
    for d in sorted(p.get("deployments") or [], key=lambda d: str(d.get("at"))):
        latest[d.get("environment") or "(unnamed)"] = d
    declared = list(p.get("targets") or [])
    names = declared or sorted(latest)
    targets = {}
    for n in names:
        d = latest.get(n)
        targets[n] = {"state": {"success": "deployed", "failure": "failed", "rolled_back": "rolled_back"}[d["outcome"]] if d else "pending",
                      "at": d["at"] if d else None}
    states = [t["state"] for t in targets.values()]
    ok = states.count("deployed")
    if not names:
        state = "not_started"
    elif ok == len(names):
        state = "complete"
    elif "failed" in states or "rolled_back" in states:
        state = "partial" if ok else ("failed" if "failed" in states else "rolled_back")
    else:
        state = "in_progress" if ok else "not_started"
    return {"state": state, "deployed": ok, "total": len(names), "targets": targets,
            "needs_recovery": [n for n, t in targets.items() if t["state"] == "failed"]}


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

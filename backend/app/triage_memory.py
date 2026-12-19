# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Learning from triage decisions.

When people suppress the same kind of finding for the same reason more than once, that decision is organisational
knowledge: "NM-SEC-010 in services/*/testdata is fixture data", "lodash prototype pollution is not used in the
build scripts". This module turns those decisions into memories:

  suggested   proposed automatically from two or more matching decisions (or created by a person from one finding);
              it changes nothing until approved
  active      approved by someone with policy rights. New findings that match it are marked with the memory:
              mode ``auto`` suppresses them (reversible, audited, the reason names the memory); mode ``suggest``
              only shows the memory's advice on the finding. Findings that are proven (a live credential, a called
              vulnerable function, a malicious release), listed in CISA KEV or critical are never auto-suppressed:
              they get the advice only
  disabled    kept for the record, no longer applied

A memory matches on rule, engine and an optional repository, path prefix and package; the narrowest scope that
covers the decisions is chosen, so a memory never grows beyond the evidence that produced it.
"""
import hashlib
import os
import posixpath
from datetime import datetime, timezone

ACTOR = "triage-memory"
LEARN_FROM = 2           # matching decisions needed before a memory is suggested


def _now():
    return datetime.now(timezone.utc).isoformat()


def _dir(path: str) -> str:
    d = posixpath.dirname(str(path or "").replace("\\", "/"))
    return d + "/" if d else ""


def _common_prefix(paths: list[str]) -> str:
    dirs = [_dir(p) for p in paths]
    if not dirs or any(not d for d in dirs):
        return ""
    pre = os.path.commonprefix(dirs)
    return pre[:pre.rfind("/") + 1] if "/" in pre else ""


def scope_of(findings: list[dict]) -> dict:
    """The narrowest match that covers every finding in the list."""
    f0 = findings[0]
    m = {"rule_id": f0.get("rule_id"), "engine": f0.get("engine")}
    repos = {f.get("repo") for f in findings}
    if len(repos) == 1:
        m["repo"] = f0.get("repo")
    pre = _common_prefix([f.get("file") or "" for f in findings])
    if pre:
        m["path_prefix"] = pre
    pkgs = {f.get("package") for f in findings}
    if len(pkgs) == 1 and f0.get("package"):
        m["package"] = f0["package"]
    return m


def matches(mem_match: dict, f: dict) -> bool:
    if mem_match.get("rule_id") and mem_match["rule_id"] != f.get("rule_id"):
        return False
    if mem_match.get("engine") and mem_match["engine"] != f.get("engine"):
        return False
    if mem_match.get("repo") and mem_match["repo"] != f.get("repo"):
        return False
    if mem_match.get("package") and mem_match["package"] != f.get("package"):
        return False
    pre = mem_match.get("path_prefix")
    return not pre or str(f.get("file") or "").replace("\\", "/").startswith(pre)


def _id(match: dict) -> str:
    return "MEM-" + hashlib.sha256(repr(sorted(match.items())).encode()).hexdigest()[:10]


def describe(match: dict) -> str:
    parts = [str(match.get("rule_id"))]
    if match.get("package"):
        parts.append(f"package {match['package']}")
    if match.get("path_prefix"):
        parts.append(f"under {match['path_prefix']}")
    parts.append(f"in {match['repo']}" if match.get("repo") else "in every repository")
    return " ".join(parts)


def protected(f: dict) -> bool:
    """Findings a memory may advise on but never suppress automatically."""
    v = f.get("verification") if isinstance(f.get("verification"), dict) else {}
    return bool(v.get("proven") or f.get("kev") or f.get("malicious") or f.get("severity") == "critical"
                or f.get("validated"))


def learn(store, f: dict, reason: str, actor: str) -> dict | None:
    """Called after a person suppresses a finding. Suggests (or strengthens) a memory when the decision repeats."""
    if not f or not f.get("rule_id"):
        return None
    mems = store.triage_memories()
    for m in mems:                                        # an existing memory already covers it: count the decision
        if m["status"] != "disabled" and matches(m.get("match") or {}, f):
            if f["id"] not in (m.get("learned_from") or []):
                m["learned_from"] = [*(m.get("learned_from") or []), f["id"]][-50:]
                m["decisions"] = len(m["learned_from"])
                m["updated_at"] = _now()
                store.save_triage_memory(m, actor, "triage.memory.reinforced")
            return m
    same = [x for x in store.findings() if x.get("status") == "suppressed" and x.get("rule_id") == f.get("rule_id")
            and x.get("engine") == f.get("engine")]
    if f["id"] not in {x["id"] for x in same}:
        same.append(f)
    if len(same) < LEARN_FROM:
        return None
    match = scope_of(same)
    reasons = [str((x.get("triage") or {}).get("reason") or "") for x in same if (x.get("triage") or {}).get("reason")]
    item = {"id": _id(match), "status": "suggested", "match": match, "mode": "auto",
            "reason": max(reasons or [reason], key=len)[:500], "summary": describe(match),
            "learned_from": [x["id"] for x in same][-50:], "decisions": len(same), "applied": 0,
            "created_by": ACTOR, "suggested_from": "repeated triage decisions", "created_at": _now()}
    return store.save_triage_memory(item, actor, "triage.memory.suggested")


def create(store, f: dict, scope: str, reason: str, actor: str) -> dict:
    """A person turns one decision into a memory (scope: rule | rule_path | rule_repo | rule_package)."""
    match = {"rule_id": f.get("rule_id"), "engine": f.get("engine")}
    if scope in ("rule_path", "rule_repo", "rule_package"):
        match["repo"] = f.get("repo")
    if scope == "rule_path" and _dir(f.get("file")):
        match["path_prefix"] = _dir(f.get("file"))
    if scope == "rule_package" and f.get("package"):
        match["package"] = f["package"]
    item = {"id": _id(match), "status": "suggested", "match": match, "mode": "auto", "reason": reason[:500],
            "summary": describe(match), "learned_from": [f["id"]], "decisions": 1, "applied": 0, "created_by": actor,
            "suggested_from": f"finding {f['id']}", "created_at": _now()}
    return store.save_triage_memory(item, actor, "triage.memory.created")


def apply(memories: list[dict], findings: list[dict]) -> int:
    """Mark incoming findings (before they are stored) with the active memories that match them."""
    active = [m for m in memories if m.get("status") == "active"]
    n = 0
    for f in findings:
        if f.get("status") not in (None, "open"):
            continue
        m = next((m for m in active if matches(m.get("match") or {}, f)), None)
        if not m:
            continue
        n += 1
        f["memory"] = {"id": m["id"], "reason": m.get("reason"), "summary": m.get("summary"), "mode": m.get("mode", "auto")}
        if m.get("mode", "auto") == "auto" and not protected(f):
            f["status"] = "suppressed"
            f["triage"] = {"status": "suppressed", "by": ACTOR, "at": _now(),
                           "reason": f"Triage memory {m['id']}: {m.get('reason') or ''}"[:1000], "memory": m["id"]}
            f["auto_triaged"] = True
    return n


def apply_existing(store, m: dict, actor: str) -> int:
    """After approval: suppress open findings already stored that match the memory (same safety rules)."""
    n = 0
    for f in store.findings():
        if f.get("status") == "open" and matches(m.get("match") or {}, f) and m.get("mode", "auto") == "auto" and not protected(f):
            store.set_status(f["id"], "suppressed", ACTOR, f"Triage memory {m['id']} (approved by {actor}): {m.get('reason') or ''}"[:1000])
            n += 1
    return n


def preview(store, match: dict) -> dict:
    fs = [f for f in store.findings() if matches(match, f)]
    return {"open": sum(f.get("status") == "open" for f in fs), "suppressed": sum(f.get("status") == "suppressed" for f in fs),
            "protected": sum(f.get("status") == "open" and protected(f) for f in fs),
            "examples": [{"id": f["id"], "title": f.get("title"), "repo": f.get("repo"), "file": f.get("file"),
                          "status": f.get("status")} for f in fs[:8]]}


def prepare(store, findings: list[dict]) -> int:
    """Before findings are evaluated and stored: add the built-in verification where a path did not (imports, SBOM
    uploads, connectors) and apply the organisation's active triage memories. Idempotent."""
    from myelin_engine import verify
    for f in findings:
        if f.get("engine") != "meta" and "verification" not in f:
            v = verify.assess(f)
            f["verification"], f["confidence"] = v, v["confidence"]
    try:
        mems = store.triage_memories()
    except Exception:  # noqa: BLE001 - a store without the table (older schema): nothing to apply
        return 0
    todo = [f for f in findings if not f.get("memory")]
    n = apply(mems, todo)
    if n:
        counts = {}
        for f in todo:
            if f.get("memory"):
                counts[f["memory"]["id"]] = counts.get(f["memory"]["id"], 0) + 1
        for m in mems:
            if m["id"] in counts:
                m["applied"] = int(m.get("applied") or 0) + counts[m["id"]]
                m["last_applied"] = _now()
                store.save_triage_memory(m, ACTOR, "triage.memory.applied")
    return n


def feedback_path() -> str:
    """Where this installation keeps its own per-rule counts (``MYELIN_RULE_FEEDBACK`` overrides the default)."""
    return os.environ.get("MYELIN_RULE_FEEDBACK") or os.path.join(
        os.environ.get("MYELIN_DATA_DIR") or os.path.expanduser("~/.myelin"), "rule_feedback.json")


def learn_reliability(before: dict | None, f: dict | None, new_status: str) -> bool:
    """A person's first decision on an open finding is evidence about its rule: fixed or accepted risk means the rule
    was right, suppressed means it was wrong. Proven findings are skipped (a suppression there is about context, not
    about the rule), and so are repeat decisions. Returns True when a decision was counted."""
    if not f or not f.get("rule_id") or (before or {}).get("status") not in (None, "open", "under_investigation"):
        return False
    if new_status not in ("fixed", "risk_accepted", "suppressed") or protected(f):
        return False
    from myelin_engine import calibration
    try:
        os.makedirs(os.path.dirname(feedback_path()), exist_ok=True)
        calibration.record(f["rule_id"], new_status != "suppressed", feedback_path())
        os.environ.setdefault("MYELIN_RULE_FEEDBACK", feedback_path())
    except OSError:
        return False
    return True

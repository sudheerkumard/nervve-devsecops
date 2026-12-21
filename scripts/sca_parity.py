#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Measure how the built-in package matching compares with another scanner's report on the same project.

    myelin scan PATH --json ours.json
    trivy fs --format json -o theirs.json PATH
    python scripts/sca_parity.py ours.json theirs.json [--min-severity high] [--json out.json]

Findings are compared as (package, version, advisory) after folding aliases (CVE, GHSA, OSV ids that name the same
vulnerability). Output: agreed, only in ours, only in theirs, with a per-severity split. "Only in" is a review list,
not a verdict: each side can be right (a newer advisory, a fixed backport, a different severity policy). Run it
over many real projects before relying on the numbers; a handful of repositories says little."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
from myelin_engine import normalize  # noqa: E402

ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
VULN_ENGINES = {"sca", "container"}


def _ids(f):
    out = {str(x).upper() for x in [f.get("cve"), f.get("rule_id"), *(f.get("aliases") or [])] if x}
    return {x for x in out if not x.startswith("NM-")}


def load_ours(path):
    doc = json.loads(Path(path).read_text())
    return [f for f in doc.get("findings", []) if f.get("package") and (f.get("engine") in VULN_ENGINES or f.get("cve"))]


def load_theirs(path):
    return [f for f in normalize.trivy(json.loads(Path(path).read_text()), "parity") if f.get("package") and f.get("engine") in VULN_ENGINES]


def _norm(name):
    return str(name or "").lower().replace("_", "-")


def compare(ours, theirs, min_sev="low"):
    floor = ORDER.get(min_sev, 1)
    ours = [f for f in ours if ORDER.get(f.get("severity"), 2) >= floor]
    theirs = [f for f in theirs if ORDER.get(f.get("severity"), 2) >= floor]
    # an id seen on either side for a package@version links all of that finding's aliases together
    def index(items):
        idx = {}
        for f in items:
            key = (_norm(f["package"]), str(f.get("version") or ""))
            idx.setdefault(key, []).append(f)
        return idx
    oi, ti = index(ours), index(theirs)
    agreed, only_o, only_t = [], [], []
    for key, flist in oi.items():
        other = ti.get(key, [])
        other_ids = set().union(*[_ids(x) for x in other]) if other else set()
        for f in flist:
            (agreed if _ids(f) & other_ids else only_o).append(f)
    for key, flist in ti.items():
        mine = oi.get(key, [])
        my_ids = set().union(*[_ids(x) for x in mine]) if mine else set()
        for f in flist:
            if not (_ids(f) & my_ids):
                only_t.append(f)
    def brief(f):
        return {"package": f["package"], "version": f.get("version"), "id": f.get("cve") or f.get("rule_id"), "severity": f.get("severity")}
    def split(items):
        c = {}
        for f in items:
            c[f.get("severity", "medium")] = c.get(f.get("severity", "medium"), 0) + 1
        return c
    total_t = len(agreed) + len(only_t)
    return {"agreed": len(agreed), "only_ours": len(only_o), "only_theirs": len(only_t),
            "recall_vs_theirs": round(len(agreed) / total_t, 4) if total_t else None,
            "only_ours_by_severity": split(only_o), "only_theirs_by_severity": split(only_t),
            "only_ours_list": [brief(f) for f in only_o], "only_theirs_list": [brief(f) for f in only_t]}


def summarize(folder):
    """Add up the per-project results (*.parity.json) a batch run wrote into FOLDER."""
    rows, tot = [], {"agreed": 0, "only_ours": 0, "only_theirs": 0}
    for f in sorted(Path(folder).glob("*.parity.json")):
        r = json.loads(f.read_text())
        rows.append((f.name[:-12], r["agreed"], r["only_ours"], r["only_theirs"], r["recall_vs_theirs"]))
        for k in tot:
            tot[k] += r[k]
    both = tot["agreed"] + tot["only_theirs"]
    lines = ["| Project | Agreed | Only ours | Only theirs | Recall vs theirs |", "|---|---|---|---|---|"]
    lines += [f"| {n} | {a} | {o} | {t} | {'-' if r is None else r} |" for n, a, o, t, r in rows]
    lines.append(f"| **All ({len(rows)} projects)** | {tot['agreed']} | {tot['only_ours']} | {tot['only_theirs']} | "
                 f"{round(tot['agreed'] / both, 4) if both else '-'} |")
    return "\n".join(lines)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 2 and argv[0] == "--summarize":
        print(summarize(argv[1]))
        return 0
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("ours"); p.add_argument("theirs")
    p.add_argument("--min-severity", default="low", choices=list(ORDER)); p.add_argument("--json")
    a = p.parse_args(argv)
    r = compare(load_ours(a.ours), load_theirs(a.theirs), a.min_severity)
    print(f"agreed {r['agreed']}  only ours {r['only_ours']}  only theirs {r['only_theirs']}  "
          f"recall vs theirs {r['recall_vs_theirs']}")
    print("only theirs by severity:", r["only_theirs_by_severity"] or "none")
    print("only ours by severity:  ", r["only_ours_by_severity"] or "none")
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

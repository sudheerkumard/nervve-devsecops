#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Score the SAST engine against an OWASP Benchmark project (Java v1.2 or Python v0.1).

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
    python3 scripts/benchmark/owasp_benchmark.py /tmp/BenchmarkPython --split even

Scoring follows the official scorecard: for every category, true-positive rate (vulnerable cases flagged) minus
false-positive rate (safe cases flagged); the overall score is the mean over categories. A case counts as flagged when a SAST
finding of the category's CWE (or an equivalent CWE) is reported in its file. --split even|odd scores only half of the
cases (by test number) so rule work can be tuned on one half and reported on the other.
"""
import argparse
import csv
import glob
import json
import os
import re
import sys
from collections import defaultdict

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "engine"))
from myelin_engine import orchestrator  # noqa: E402

# categories whose CWE the engine may legitimately report under a sibling id
EQUIV = {"22": {"22", "23", "36", "73"}, "78": {"78", "77", "88"}, "79": {"79", "80", "83"}, "89": {"89", "564"},
         "90": {"90"}, "327": {"327", "326", "328", "916"}, "328": {"328", "327", "326", "916"},
         "330": {"330", "338", "331", "336", "337"}, "501": {"501"}, "614": {"614", "1004", "311"}, "643": {"643"},
         "94": {"94", "95", "96"},
         "91": {"91", "643"}, "611": {"611", "776"}, "502": {"502"}}


def load(project):
    exp = glob.glob(os.path.join(project, "expectedresults-*.csv"))[0]
    rows = {}
    for r in csv.reader(open(exp)):
        if not r or r[0].startswith("#"):
            continue
        rows[r[0]] = (r[1], r[2].strip().lower() == "true", r[3].strip())
    return rows


def testdir(project):
    for c in ("testcode", "src/main/java/org/owasp/benchmark/testcode"):
        if os.path.isdir(os.path.join(project, c)):
            return os.path.join(project, c)
    sys.exit("no testcode directory found")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--split", choices=["all", "even", "odd"], default="all")
    ap.add_argument("--json")
    a = ap.parse_args()
    rows, td = load(a.project), testdir(a.project)
    res = orchestrator.scan(td, repo="bench", engines=["sast"], use_external=True)
    hit = defaultdict(set)
    for f in res["findings"]:
        m = re.search(r"(\d+)", str(f.get("cwe") or ""))
        hit[os.path.splitext(os.path.basename(f["file"]))[0]].add(m.group(1) if m else "")
    cat = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    for name, (c, real, cwe) in rows.items():
        n = int(re.search(r"(\d+)$", name).group(1))
        if (a.split == "even" and n % 2) or (a.split == "odd" and not n % 2):
            continue
        flagged = bool(hit.get(name, set()) & EQUIV.get(cwe, {cwe}))
        cat[c]["tp" if real and flagged else "fn" if real else "fp" if flagged else "tn"] += 1
    out, scores = [], []
    for c, v in sorted(cat.items()):
        tpr = v["tp"] / max(1, v["tp"] + v["fn"]); fpr = v["fp"] / max(1, v["fp"] + v["tn"])
        out.append({"category": c, "cases": sum(v.values()), "tpr": round(tpr, 3), "fpr": round(fpr, 3), "score": round(tpr - fpr, 3)})
        scores.append(tpr - fpr)
    avg = sum(scores) / max(1, len(scores))
    print(f"{os.path.basename(a.project.rstrip('/'))}  split={a.split}  engines=sast  findings={len(res['findings'])}")
    print(f"{'category':<14}{'cases':>6}{'TPR':>8}{'FPR':>8}{'score':>8}")
    for r in out:
        print(f"{r['category']:<14}{r['cases']:>6}{r['tpr']*100:>7.0f}%{r['fpr']*100:>7.0f}%{r['score']*100:>7.0f}%")
    print(f"{'AVERAGE':<14}{'':>6}{'':>8}{'':>8}{avg*100:>7.0f}%")
    if a.json:
        json.dump({"project": os.path.basename(a.project.rstrip('/')), "split": a.split, "average": round(avg, 3), "categories": out}, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()

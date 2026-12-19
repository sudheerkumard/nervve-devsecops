# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Score the built-in cross-function taint engine on an OWASP Benchmark project, on its own (no other analyser).

    python3 scripts/benchmark/taint_eval.py /tmp/BenchmarkPython --split odd
    python3 scripts/benchmark/taint_eval.py /tmp/BenchmarkJava --split odd --lang java

Scoring is the Benchmark's: for each category, true positive rate minus false positive rate (a tool that flags
everything and a tool that flags nothing both score 0). Only the categories the engine's sinks cover are scored.
The engine is built from the rules of thumb in ``taint_py.py`` / ``taint_java.py``; tune on the even half, report the odd.
"""
import argparse
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "engine"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from owasp_benchmark import EQUIV, load, testdir  # noqa: E402

COVERED = {"py": {"cmdi", "codeinj", "sqli", "pathtraver", "xss", "xpathi", "ldapi", "deserialization", "redirect", "trustbound", "xxe"},
           "java": {"cmdi", "sqli", "pathtraver", "xss", "xpathi", "ldapi", "trustbound"}}
EQUIV = {**EQUIV, "94": {"94", "95", "96"}}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--split", choices=["all", "even", "odd"], default="all")
    ap.add_argument("--lang", choices=["py", "java"], default="py")
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    rows, td = load(a.project), testdir(a.project)
    if a.lang == "py":
        from myelin_engine import taint_py as eng
    else:
        from myelin_engine import taint_java as eng
    found = defaultdict(set)
    for f in eng.analyse(td):
        m = re.search(r"(\d+)", str(f.get("cwe") or ""))
        found[os.path.splitext(os.path.basename(f["file"]))[0]].add(m.group(1) if m else "")
    cat = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    for name, (c, real, cwe) in rows.items():
        n = int(re.search(r"(\d+)$", name).group(1))
        if c not in COVERED[a.lang] or (a.split == "even" and n % 2) or (a.split == "odd" and not n % 2):
            continue
        flagged = bool(found.get(name, set()) & EQUIV.get(cwe, {cwe}))
        cat[c]["tp" if real and flagged else "fn" if real else "fp" if flagged else "tn"] += 1
    print(f"{os.path.basename(a.project.rstrip('/'))}  split={a.split}  engine=myelin-taint ({a.lang})")
    print(f"{'category':<16}{'cases':>6}{'TPR':>8}{'FPR':>8}{'score':>8}")
    scores = []
    for c, v in sorted(cat.items()):
        tpr = v["tp"] / max(1, v["tp"] + v["fn"]); fpr = v["fp"] / max(1, v["fp"] + v["tn"])
        scores.append(tpr - fpr)
        print(f"{c:<16}{sum(v.values()):>6}{tpr * 100:>7.0f}%{fpr * 100:>7.0f}%{(tpr - fpr) * 100:>7.0f}%")
    print(f"{'AVERAGE':<16}{'':>6}{'':>8}{'':>8}{sum(scores) / max(1, len(scores)) * 100:>7.0f}%")
    if a.json:
        import json
        json.dump({"split": a.split, "average": round(sum(scores) / max(1, len(scores)), 3)}, open(a.json, "w"))


if __name__ == "__main__":
    main()

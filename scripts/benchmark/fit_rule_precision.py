#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Count, for every SAST rule, how many of its findings were true and false on labelled OWASP Benchmark code, and write
engine/myelin_engine/data/rule_precision.json (read by ``calibration.py``).

    python3 scripts/benchmark/fit_rule_precision.py /tmp/BenchmarkPython /tmp/BenchmarkJava --split even

Only the chosen half of each project's cases (by test number) is counted. Score the other half with
``calibration_report.py --split odd`` to see how the numbers behave on cases the fit never saw.

Labelling: a finding is true when it sits in a case that is a real vulnerability and its CWE is the case's CWE or an
equivalent one; every other finding in a labelled case is false. This penalises a rule that reports the right place
under a different CWE number, so a low count here means "does not agree with the benchmark's label", which is what the
confidence needs to know, but it is not proof the rule is wrong in your code. Counts are shipped with their source.
"""
import argparse
import json
import os
import re
import sys
from collections import defaultdict
from datetime import date

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "engine"))
from owasp_benchmark import EQUIV, load, testdir  # noqa: E402
from myelin_engine import orchestrator  # noqa: E402

OUT = os.path.join(HERE, "..", "..", "engine", "myelin_engine", "data", "rule_precision.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("projects", nargs="+")
    ap.add_argument("--split", choices=["all", "even", "odd"], default="even")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args()
    counts = defaultdict(lambda: [0, 0])
    names = []
    for proj in a.projects:
        rows, td = load(proj), testdir(proj)
        names.append(os.path.basename(proj.rstrip("/")))
        res = orchestrator.scan(td, repo="bench", engines=["sast"], use_external=True)
        for f in res["findings"]:
            if f.get("engine") != "sast":
                continue
            name = os.path.splitext(os.path.basename(f.get("file") or ""))[0]
            if name not in rows:
                continue
            n = int(re.search(r"(\d+)$", name).group(1))
            if (a.split == "even" and n % 2) or (a.split == "odd" and not n % 2):
                continue
            _, real, cwe = rows[name]
            m = re.search(r"(\d+)", str(f.get("cwe") or ""))
            same = bool(m and m.group(1) in EQUIV.get(cwe, {cwe}))
            counts[f["rule_id"]][0 if real and same else 1] += 1
    doc = {"_note": "Counts of true and false findings per rule on labelled benchmark code. See calibration.py. "
                    "Rebuild with scripts/benchmark/fit_rule_precision.py.",
           "fitted_on": names, "cases_used": a.split, "built": date.today().isoformat(),
           "labels": "true = real-vulnerability case and same or equivalent CWE; false = any other finding in a labelled case",
           "rules": {k: v for k, v in sorted(counts.items())}}
    json.dump(doc, open(a.out, "w"), indent=1)
    tot = sum(sum(v) for v in counts.values())
    print(f"{len(counts)} rules, {tot} labelled findings from {', '.join(names)} (cases: {a.split}) -> {a.out}")


if __name__ == "__main__":
    main()

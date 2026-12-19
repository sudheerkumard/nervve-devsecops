#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""How far can the finding confidence be trusted? Measure it against an OWASP Benchmark project.

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
    python3 scripts/benchmark/calibration_report.py /tmp/BenchmarkPython --split odd

Every Benchmark case is labelled: a real vulnerability or a safe look-alike. A SAST finding of the case's weakness
(or an equivalent one) in a real case is a true positive; the same finding in a safe case, or a finding of a different
weakness, is a false positive. Each finding carries the engine's confidence (see ``verify.py``). A trustworthy
confidence behaves like a probability: of the findings scored 0.7, about 70 percent should be true.

Reported:
  * precision of all findings, and per verdict (confirmed / likely / needs_review / likely_false_positive)
  * reliability table: confidence bands against the share that were true
  * Brier score (mean squared error of the confidence as a probability; lower is better, 0.25 = no information)
  * expected calibration error (ECE: weighted gap between confidence and observed precision per band)
  * precision at several confidence thresholds, with how many true findings are kept (the cost of filtering)

The benchmark is a lab set, not your code. Use the figures to compare versions of the engine, not as a promise about
your repository.
"""
import argparse
import json
import os
import re
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "engine"))
from owasp_benchmark import EQUIV, load, testdir  # noqa: E402
from myelin_engine import orchestrator  # noqa: E402

BANDS = [(0.0, 0.4), (0.4, 0.55), (0.55, 0.7), (0.7, 0.85), (0.85, 1.01)]
THRESHOLDS = [0.0, 0.4, 0.55, 0.7, 0.85]


def label(findings, rows, split):
    """[(confidence, verdict, is_true)] for every SAST finding that lands in a labelled case file."""
    out = []
    for f in findings:
        if f.get("engine") != "sast":
            continue
        name = os.path.splitext(os.path.basename(f.get("file") or ""))[0]
        if name not in rows:
            continue
        n = int(re.search(r"(\d+)$", name).group(1))
        if (split == "even" and n % 2) or (split == "odd" and not n % 2):
            continue
        _, real, cwe = rows[name]
        m = re.search(r"(\d+)", str(f.get("cwe") or ""))
        same = bool(m and m.group(1) in EQUIV.get(cwe, {cwe}))
        verdict = (f.get("verification") or {}).get("verdict") or ""
        out.append((float(f.get("confidence") or 0), verdict, bool(real and same)))
    return out


def brier(pairs):
    return sum((c - (1.0 if t else 0.0)) ** 2 for c, _, t in pairs) / max(1, len(pairs))


def reliability(pairs):
    table, ece = [], 0.0
    for lo, hi in BANDS:
        grp = [(c, t) for c, _, t in pairs if lo <= c < hi]
        if not grp:
            continue
        conf = sum(c for c, _ in grp) / len(grp)
        obs = sum(1 for _, t in grp if t) / len(grp)
        ece += len(grp) / max(1, len(pairs)) * abs(conf - obs)
        table.append({"band": f"{lo:.2f}-{min(hi, 1.0):.2f}", "findings": len(grp), "mean_confidence": round(conf, 3),
                      "observed_precision": round(obs, 3)})
    return table, ece


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--split", choices=["all", "even", "odd"], default="all")
    ap.add_argument("--json")
    a = ap.parse_args()
    rows, td = load(a.project), testdir(a.project)
    res = orchestrator.scan(td, repo="bench", engines=["sast"], use_external=True)
    pairs = label(res["findings"], rows, a.split)
    if not pairs:
        sys.exit("no labelled findings: is the SAST engine installed?")
    real = sum(1 for n, (c, r, w) in rows.items()
               if r and (a.split == "all" or (int(re.search(r"(\d+)$", n).group(1)) % 2 == (0 if a.split == "even" else 1))))
    tp = sum(1 for _, _, t in pairs if t)
    print(f"{os.path.basename(a.project.rstrip('/'))}  split={a.split}  findings={len(pairs)}  true={tp}  "
          f"precision={tp / len(pairs):.1%}  real cases={real}")
    table, ece = reliability(pairs)
    print(f"Brier score {brier(pairs):.3f}   (0.250 = no information)    expected calibration error {ece:.3f}")
    print(f"\n{'confidence band':<16}{'findings':>9}{'mean conf.':>12}{'observed precision':>20}")
    for r in table:
        print(f"{r['band']:<16}{r['findings']:>9}{r['mean_confidence']:>12.2f}{r['observed_precision']*100:>19.0f}%")
    verdicts = defaultdict(list)
    for c, v, t in pairs:
        verdicts[v].append(t)
    print(f"\n{'verdict':<24}{'findings':>9}{'precision':>11}")
    for v in ("confirmed", "likely", "needs_review", "likely_false_positive"):
        if verdicts.get(v):
            print(f"{v:<24}{len(verdicts[v]):>9}{sum(verdicts[v]) / len(verdicts[v]) * 100:>10.0f}%")
    print(f"\n{'keep findings with confidence >=':<34}{'kept':>6}{'precision':>11}{'true findings kept':>20}")
    cut = []
    for th in THRESHOLDS:
        kept = [t for c, _, t in pairs if c >= th]
        if kept:
            k = sum(kept)
            cut.append({"threshold": th, "kept": len(kept), "precision": round(k / len(kept), 3), "true_kept": round(k / max(1, tp), 3)})
            print(f"{th:<34.2f}{len(kept):>6}{k / len(kept) * 100:>10.0f}%{k / max(1, tp) * 100:>19.0f}%")
    if a.json:
        json.dump({"project": os.path.basename(a.project.rstrip("/")), "split": a.split, "findings": len(pairs), "true": tp,
                   "precision": round(tp / len(pairs), 3), "brier": round(brier(pairs), 4), "ece": round(ece, 4),
                   "reliability": table, "thresholds": cut}, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()

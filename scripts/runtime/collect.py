#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Send what is running in a Kubernetes cluster to RAT Flea DevSec, so findings in deployed code are marked.

    python3 scripts/runtime/collect.py --url https://devsec.example.com --cluster prod          # API key in MYELIN_API_KEY
    kubectl get deploy,sts,ds,cronjob,job,pod,svc,ing -A -o json | python3 scripts/runtime/collect.py --url ... --stdin

Only names, namespaces, images and labels are read. Run it from a CronJob or CI schedule (every hour is plenty). The
inventory expires after seven days, so a cluster that stops reporting stops counting as "running". Needs a key with scans:write.
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.request

KINDS = "deploy,sts,ds,cronjob,job,pod,svc,ing"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--cluster", default="default")
    ap.add_argument("--stdin", action="store_true", help="read kubectl JSON from standard input instead of running kubectl")
    ap.add_argument("--context", help="kubectl context")
    a = ap.parse_args()
    key = os.environ.get("MYELIN_API_KEY")
    if not key:
        print("set MYELIN_API_KEY", file=sys.stderr)
        return 2
    if a.stdin:
        doc = json.load(sys.stdin)
    else:
        cmd = ["kubectl"] + (["--context", a.context] if a.context else []) + ["get", KINDS, "-A", "-o", "json"]
        doc = json.loads(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)
    req = urllib.request.Request(a.url.rstrip("/") + "/api/v1/runtime/inventory", method="POST",
                                 data=json.dumps({"cluster": a.cluster, "kubernetes": doc}).encode(),
                                 headers={"Content-Type": "application/json", "X-API-Key": key})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
        out = json.load(r)
    print(f"{out['workloads']} workloads sent; matched repositories: {', '.join(out['matched_repositories']) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

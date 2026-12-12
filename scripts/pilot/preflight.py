#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Pilot preflight: run read-only checks against a deployed RAT Flea DevSec installation and print PASS/WARN/FAIL.

    python3 scripts/pilot/preflight.py https://devsec.example.com --key <API key or token>

Nothing is created or changed. Run it before the first customer pilot, after every upgrade, and attach the output to the
pilot report. Exit code 0 when nothing failed."""
import argparse
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

OK, WARN, FAIL = "PASS", "WARN", "FAIL"


def call(base, path, key, verify=True, timeout=15):
    req = urllib.request.Request(base.rstrip("/") + path, headers={"X-API-Key": key, "Authorization": f"Bearer {key}", "Accept": "application/json"})
    ctx = None if verify else ssl._create_unverified_context()
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            body = r.read()
            return r.status, (json.loads(body) if body[:1] in (b"{", b"[") else {}), dict(r.headers), time.time() - t
    except urllib.error.HTTPError as e:
        return e.code, {}, dict(e.headers or {}), time.time() - t
    except Exception as e:                                           # noqa: BLE001 - report, never crash
        return 0, {"error": str(e)}, {}, time.time() - t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--key", required=True)
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab installations only; reported as WARN)")
    a = ap.parse_args()
    res = []

    def check(name, status, detail=""):
        res.append((status, name, detail))
        print(f"{status:<5} {name}" + (f"  - {detail}" if detail else ""))

    v = not a.insecure
    if a.insecure:
        check("TLS verification", WARN, "skipped (--insecure)")
    elif a.base.startswith("http://"):
        check("TLS", FAIL, "plain HTTP: customer installations must use HTTPS")
    else:
        check("TLS", OK, "certificate verified")
    s, d, h, dt = call(a.base, "/api/health", a.key, v)
    mode = d.get("mode")
    check("Health endpoint", OK if s == 200 and d.get("status") == "ok" else FAIL, f"status {s}, version {d.get('version')}, mode {d.get('mode')}, {dt*1000:.0f} ms")
    s, d, h, dt = call(a.base, "/api/v1/license", a.key, v)
    if s == 200:
        st = d.get("state")
        bad = st in ("restricted", "trial_ended")
        check("Licence", FAIL if bad else WARN if st in ("expiring", "grace") else OK, f"state {st}; {d.get('reason') or ''} {('days left: ' + str(d.get('days_remaining'))) if d.get('days_remaining') is not None else ''}".strip())
    else:
        check("Licence", FAIL, f"status {s}")
    s, d, h, dt = call(a.base, "/api/v1/enterprise/capabilities", a.key, v)
    if s == 200:
        items = d.get("capabilities") or d.get("items") or d
        check("Enterprise capabilities", OK, f"{len(items) if hasattr(items, '__len__') else '?'} reported")
    elif s in (402, 404):
        check("Enterprise capabilities", WARN, f"status {s}: Community edition or capabilities locked")
    else:
        check("Enterprise capabilities", FAIL, f"status {s}")
    for name, path in (("Findings API", "/api/findings"), ("Repositories", "/api/repos"), ("Summary", "/api/summary")):
        s, d, h, dt = call(a.base, path, a.key, v)
        check(name, OK if s == 200 else WARN if s == 404 else FAIL, f"status {s}, {dt*1000:.0f} ms")
    s, d, h, dt = call(a.base, "/api/findings", "invalid-key-for-test", v)
    check("Rejects an invalid key", OK if s in (401, 403) else WARN if mode == "demo" else FAIL,
          f"status {s}" + ("; demonstration mode accepts any key: never use it for customer data" if mode == "demo" and s == 200 else ""))
    s, d, h, dt = call(a.base, "/", a.key, v)
    sec = {k.lower() for k in h}
    missing = [x for x in ("content-security-policy", "x-content-type-options") if x not in sec]
    check("Security headers", OK if not missing else WARN, "missing: " + ", ".join(missing) if missing else "CSP and nosniff present")
    fails = sum(1 for r in res if r[0] == FAIL)
    print(f"\n{len(res) - fails - sum(1 for r in res if r[0] == WARN)} passed, {sum(1 for r in res if r[0] == WARN)} warnings, {fails} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""CLI for release promotion: upload test and coverage results, record a penetration test, and promote a build to a
stage through the platform's security, quality and approval gates.

  myelin quality --repo shop --junit build/test-results/*.xml --coverage coverage.xml
  myelin pentest --repo shop --tester "Acme Red Team" --result pass --high 0 --critical 0 --report report.pdf
  myelin promote --repo shop --stage qa                          # request, then pass the stage gate (exit 0) or block (1)
  myelin promote --repo shop --stage production --dast-target shop-qa --wait 86400   # wait up to a day for approvals
  myelin promote --repo shop --stage production --hotfix --hotfix-reason "INC0012345"  # expedited approvals, all checks
  myelin deployed --repo shop --stage production --outcome success                    # after post-deploy checks (DORA)
  myelin deployed --repo shop --stage production --probe https://shop.example.com/health --watch-seconds 1800
                                                         # G6: watch the live service; unhealthy = failure, exit 3
  myelin last-good --repo shop --stage production --exclude "$GITHUB_SHA"             # the version to roll back to
  myelin artifact register --repo shop --file dist/shop.zip --file out/Shop.1.2.0.nupkg --sign cosign
                                                         # zip / NuGet / DACPAC: SHA-256 + signature, recorded for the commit
  myelin artifact verify --repo shop --file dist/shop.zip --require-signed   # before deploying: is this what was built?

The commit defaults to the CI's commit variable. Needs MYELIN_SERVER and MYELIN_API_KEY.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET


def _commit(a):
    return a.commit or os.getenv("GITHUB_SHA") or os.getenv("CI_COMMIT_SHA") or os.getenv("BUILD_SOURCEVERSION") or \
        os.getenv("BITBUCKET_COMMIT") or os.getenv("GIT_COMMIT") or ""


def _api(server, method, path, body=None):
    req = urllib.request.Request(server.rstrip("/") + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "X-API-Key": os.getenv("MYELIN_API_KEY") or ""})
    ctx = ssl.create_default_context()
    if os.getenv("MYELIN_CA_FILE"):
        ctx.load_verify_locations(os.environ["MYELIN_CA_FILE"])
    try:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:  # myelin:ignore[NM-SAST-010] -- operator-configured MYELIN_SERVER
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read() or b"{}").get("detail", e.reason)
        except ValueError:
            detail = e.reason
        raise SystemExit(f"myelin: the platform answered {e.code}: {detail}") from None
    except (urllib.error.URLError, OSError) as e:
        raise SystemExit(f"myelin: cannot reach {server}: {getattr(e, 'reason', e)} (failing closed)") from None


def _server(a):
    s = a.server or os.getenv("MYELIN_SERVER")
    if not s:
        raise SystemExit("myelin: set --server or MYELIN_SERVER")
    return s


def _files(patterns):
    out = []
    for p in patterns or []:
        out += sorted(glob.glob(p, recursive=True)) or ([p] if os.path.exists(p) else [])
    return out


# --------------------------------------------------------------------------- test and coverage reports
def junit_totals(paths) -> dict:
    total = failed = skipped = 0
    for p in paths:
        root = ET.parse(p).getroot()
        suites = [root] if root.tag == "testsuite" else root.findall(".//testsuite")
        if root.tag == "testsuites" and root.get("tests") and not suites:
            suites = [root]
        for s in suites:
            if s.findall("testsuite"):            # nested suites are counted through their children
                continue
            if s.get("tests") is not None:
                total += int(float(s.get("tests") or 0))
                failed += int(float(s.get("failures") or 0)) + int(float(s.get("errors") or 0))
                skipped += int(float(s.get("skipped") or s.get("disabled") or 0))
            else:
                cases = s.findall("testcase")
                total += len(cases)
                failed += sum(1 for c in cases if c.find("failure") is not None or c.find("error") is not None)
                skipped += sum(1 for c in cases if c.find("skipped") is not None)
    return {"total": total, "failed": failed, "skipped": skipped}


def coverage_percent(paths) -> float | None:
    """Line coverage from Cobertura / coverage.py XML, JaCoCo XML, LCOV, coverage.py JSON or Istanbul json-summary."""
    covered = valid = 0
    pct = []
    for p in paths:
        text = open(p, encoding="utf-8", errors="ignore").read()
        if p.endswith(".json"):
            d = json.loads(text)
            if "totals" in d:                                         # coverage.py json
                covered += d["totals"].get("covered_lines", 0)
                valid += d["totals"].get("num_statements", 0)
            elif "total" in d:                                        # istanbul json-summary
                covered += d["total"]["lines"]["covered"]
                valid += d["total"]["lines"]["total"]
            continue
        if text.lstrip().startswith("<"):
            root = ET.fromstring(text)
            if root.tag == "coverage" and root.get("lines-valid"):    # Cobertura / coverage.py xml
                covered += int(root.get("lines-covered"))
                valid += int(root.get("lines-valid"))
            elif root.tag == "coverage" and root.get("line-rate"):
                pct.append(float(root.get("line-rate")) * 100)
            elif root.tag == "report":                                # JaCoCo
                c = next((x for x in root.findall("counter") if x.get("type") == "LINE"), None)
                if c is not None:
                    covered += int(c.get("covered"))
                    valid += int(c.get("covered")) + int(c.get("missed"))
            continue
        lf = sum(int(x) for x in re.findall(r"(?m)^LF:(\d+)", text))  # LCOV
        lh = sum(int(x) for x in re.findall(r"(?m)^LH:(\d+)", text))
        covered, valid = covered + lh, valid + lf
    if valid:
        return round(100.0 * covered / valid, 2)
    return round(sum(pct) / len(pct), 2) if pct else None


def cmd_quality(a):
    junit, cov = _files(a.junit), _files(a.coverage)
    if not junit and a.tests is None:
        print("myelin quality: no JUnit report found (give --junit PATH or --tests/--failed)", file=sys.stderr)
        return 2
    tests = junit_totals(junit) if junit else {"total": a.tests, "failed": a.failed or 0, "skipped": 0}
    coverage = coverage_percent(cov) if cov else a.coverage_percent
    body = {"repo": a.repo, "commit": _commit(a), "tests": tests, "coverage": coverage,
            "source": ", ".join(os.path.basename(x) for x in (junit + cov))[:200]}
    if len(body["commit"]) < 7:
        print("myelin quality: give --commit (no CI commit variable found)", file=sys.stderr)
        return 2
    if a.sonar_status:
        with open(a.sonar_status, encoding="utf-8") as fh:
            body["sonar"] = json.load(fh)
    _api(_server(a), "POST", "/api/v1/releases/quality", body)
    print(f"myelin quality: {tests['total']} tests, {tests['failed']} failed, {tests['skipped']} skipped"
          + (f", {coverage:g}% line coverage" if coverage is not None else ", no coverage report") + f" recorded for {a.repo}@{body['commit'][:12]}")
    return 0


def cmd_pentest(a):
    sha = None
    if a.report:
        sha = hashlib.sha256(open(a.report, "rb").read()).hexdigest()
    body = {"repo": a.repo, "commit": a.commit or None, "version": a.version, "tester": a.tester, "scope": a.scope or "",
            "result": a.result, "open": {"critical": a.critical, "high": a.high, "medium": a.medium, "low": a.low},
            "performed_at": a.date, "report_sha256": sha, "report_url": a.report_url}
    r = _api(_server(a), "POST", "/api/v1/releases/pentests", body)
    print(f"myelin pentest: {a.result} recorded for {a.repo} (id {r['id']})" + (f", report sha256 {sha[:16]}…" if sha else ""))
    return 0


def _print_checks(p):
    marks = {"pass": "PASS", "fail": "FAIL", "pending": "WAIT"}
    print(f"myelin promote: {p['repo']}@{p['commit'][:12]} → {p.get('rules', {}).get('stage_label', p['stage'])}: "
          f"{p['status'].replace('_', ' ').upper()}")
    for c in p.get("checks") or []:
        print(f"  [{marks.get(c['status'], c['status'])}] {c['label']}: {c['detail']}")


def cmd_promote(a):
    server, commit = _server(a), _commit(a)
    if len(commit) < 7:
        print("myelin promote: give --commit (no CI commit variable found)", file=sys.stderr)
        return 2
    p = _api(server, "POST", "/api/v1/releases/promotions",
             {"repo": a.repo, "commit": commit, "stage": a.stage, "dast_target": a.dast_target, "note": a.note or "",
              "hotfix": bool(a.hotfix), "hotfix_reason": a.hotfix_reason, "window_start": a.window_start, "window_end": a.window_end,
              "targets": a.target or None})
    _print_checks(p)
    deadline = time.time() + (a.wait or 0)
    while p["status"] == "awaiting_approval" and time.time() < deadline:
        time.sleep(min(a.poll, max(1, deadline - time.time())))
        p = _api(server, "GET", f"/api/v1/releases/promotions/{p['id']}")
        if p["status"] != "awaiting_approval":
            _print_checks(p)
    if p["status"] in ("blocked", "rejected"):
        return 1
    if p["status"] == "awaiting_approval":
        print(f"myelin promote: waiting for approval — approve it in RAT Flea DevSec (promotion {p['id']}), then re-run "
              "this step", file=sys.stderr)
        return 1
    q = urllib.parse.urlencode({"repo": a.repo, "commit": commit, "stage": a.stage, "record": "false" if a.dry_run else "true",
                      "manifest_hash": a.manifest_hash or ""})
    g = _api(server, "GET", f"/api/v1/releases/gate?{q}")
    if g["decision"] != "allow":
        print(f"myelin promote: BLOCK at the {a.stage} gate — {g.get('reason')}", file=sys.stderr)
        return 1
    print(f"myelin promote: ALLOW — deploy {a.repo}@{commit[:12]} to {a.stage}" + (" (dry run, not recorded)" if a.dry_run else ""))
    return 0


def _probe(url, expect, timeout=15):
    """One health probe: (passed, detail). Redirects are not followed, so a login page never counts as healthy."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kw):
            return None
    if not url.lower().startswith(("https://", "http://")):
        return False, "not an http(s) URL"
    try:
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        with opener.open(urllib.request.Request(url, headers={"User-Agent": "RAT-Flea-DevSec-verify"}), timeout=timeout) as r:  # myelin:ignore[NM-SAST-010] -- operator-supplied health endpoint
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except (urllib.error.URLError, OSError) as e:
        return False, f"unreachable: {getattr(e, 'reason', e)}"
    return code == expect, f"HTTP {code}"


def watch(urls, expect=200, seconds=0, interval=30, max_failures=0, sleep=time.sleep, probe=_probe):
    """Probe each URL now and every `interval` seconds for `seconds`; a URL that fails more than `max_failures`
    times is unhealthy. Returns the named checks."""
    fails = {u: 0 for u in urls}
    last = {u: "" for u in urls}
    deadline = time.monotonic() + max(0, seconds)
    while True:
        for u in urls:
            ok, detail = probe(u, expect)
            last[u] = detail
            if not ok:
                fails[u] += 1
        if time.monotonic() + interval > deadline:
            break
        sleep(interval)
    return [{"name": u, "status": "pass" if fails[u] <= max_failures else "fail",
             "detail": last[u] + (f" · {fails[u]} failed probe(s)" if fails[u] else "")} for u in urls]


def cmd_deployed(a):
    commit = _commit(a)
    if len(commit) < 7:
        print("myelin deployed: give --commit (no CI commit variable found)", file=sys.stderr)
        return 2
    run_url = a.run_url
    if not run_url and os.getenv("GITHUB_RUN_ID"):
        run_url = f"{os.getenv('GITHUB_SERVER_URL', 'https://github.com')}/{os.getenv('GITHUB_REPOSITORY')}/actions/runs/{os.getenv('GITHUB_RUN_ID')}"
    checks = []
    for c in a.health_check or []:
        name, _, st = c.partition("=")
        if st not in ("pass", "fail"):
            print(f"myelin deployed: --health-check wants name=pass or name=fail, got '{c}'", file=sys.stderr)
            return 2
        checks.append({"name": name, "status": st, "detail": "reported by the pipeline"})
    if a.probe:
        checks += watch(a.probe, a.expect_status, a.watch_seconds, a.interval, a.max_failures)
    health = {"checks": checks} if checks else None
    r = _api(_server(a), "POST", "/api/v1/releases/deployments",
             {"repo": a.repo, "commit": commit, "stage": a.stage, "outcome": a.outcome, "environment": a.environment,
              "run_url": run_url, "note": a.note or "", "artifact": a.artifact, "rolled_back_to": a.rolled_back_to,
              "health": health, "tree_hash": _tree_hash(a.dir, a.exclude) if getattr(a, "dir", None) else None})
    print(f"myelin deployed: {r['outcome']} recorded for {a.repo}@{commit[:12]} in {a.stage} (id {r['id']})")
    unhealthy = (r.get("health") or {}).get("status") == "unhealthy"
    if unhealthy:
        for c in r["health"]["checks"]:
            if c["status"] != "pass":
                print(f"  health check failed: {c['name']} — {c['detail']}", file=sys.stderr)
        print("myelin deployed: post-deploy verification failed (exit 3: roll back)", file=sys.stderr)
    return 3 if unhealthy else 0


def cmd_last_good(a):
    q = urllib.parse.urlencode({k: v for k, v in {"repo": a.repo, "stage": a.stage, "exclude": a.exclude or _commit(a),
                                                  "environment": a.environment}.items() if v})
    r = _api(_server(a), "GET", f"/api/v1/releases/last-good?{q}")
    if a.format == "commit":
        print(r["commit"])
    elif a.format == "artifact":
        print(r.get("artifact") or r["commit"])
    else:
        print(json.dumps(r, indent=2))
    g = r.get("gate_now")
    if g and g["decision"] == "block":
        print(f"myelin last-good: note — the deployment gate would now block {r['commit'][:12]} "
              f"({g['blocking']} blocking finding(s), {g['open_p0']} open P0); a rollback is still allowed", file=sys.stderr)
    return 0


def _tree_hash(root, excludes=None):
    """One SHA-256 for a directory: every file's relative path and content hash, in order. Used to notice manual changes
    to deployed files (IIS content, scheduled-task definitions, configuration)."""
    import fnmatch
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise SystemExit(f"myelin: --dir {root} is not a directory")
    rows = []
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for f in sorted(files):
            rel = os.path.relpath(os.path.join(base, f), root).replace(os.sep, "/")
            if any(fnmatch.fnmatch(rel, x) or fnmatch.fnmatch(f, x) for x in (excludes or [])):
                continue
            rows.append(f"{rel}\0{_sha256_file(os.path.join(base, f))}\n")
    return hashlib.sha256("".join(rows).encode()).hexdigest()


def cmd_classify(a):
    tm = {"url": a.threat_model_url, "reviewed_at": a.threat_model_reviewed, "reviewed_by": a.threat_model_reviewer}
    r = _api(_server(a), "POST", "/api/v1/releases/classification",
             {"repo": a.repo, "criticality": a.criticality, "data_classification": a.data, "owner": a.owner,
              "threat_model": {k: v for k, v in tm.items() if v}, "notes": a.notes or ""})
    print(f"myelin classify: {a.repo} recorded as {r['criticality']} criticality, {r['data_classification']} data, owner {r['owner']}")
    return 0


def cmd_github_posture(a):
    """Check the repository's GitHub settings (rulesets, environments, token, runners) and fail on findings at or above a level."""
    from . import github_settings as G
    if a.settings:
        with open(a.settings, encoding="utf-8") as f:
            settings = json.load(f)
    else:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
        if not token:
            raise SystemExit("myelin github-posture: set GITHUB_TOKEN (a token that can read repository administration) or pass --settings FILE")
        settings = G.collect(a.repo, token)
    found = G.assess(settings, a.repo)
    order = ["info", "low", "medium", "high", "critical"]
    for f in found:
        print(f"  [{f['severity']}] {f['rule_id']} {f['title']}" + (f" ({f['evidence']})" if f["evidence"] else ""))
    print(f"myelin github-posture: {a.repo}: {len(found)} finding(s)")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(found, fh, indent=2)
    bad = [f for f in found if order.index(f["severity"]) >= order.index(a.fail_on)]
    return 1 if bad and a.fail_on != "none" else 0


def cmd_emergency(a):
    r = _api(_server(a), "POST", "/api/v1/releases/emergency",
             {"repo": a.repo, "commit": _commit(a), "stage": a.stage, "reason": a.reason, "incident": a.incident, "hours": a.hours})
    print(f"myelin emergency: {a.repo}@{r['commit'][:12]} may go to {r['stage_label']} without approvals until {r['expires_at'][:16]} UTC. "
          f"Review due {r['review']['due'][:10]} by someone other than {r['granted_by']}.")
    return 0


def cmd_observe(a):
    body = {"repo": a.repo, "environment": a.environment, "stage": a.stage or "", "commit": a.commit or "",
            "tree_hash": _tree_hash(a.dir, a.exclude) if a.dir else "", "source": a.source or "",
            "items": [{"name": os.path.basename(f), "sha256": _sha256_file(f)} for spec in (a.item or []) for f in _files([spec])]}
    r = _api(_server(a), "POST", "/api/v1/releases/observed", body)
    print(f"myelin observe: {a.repo} on {a.environment}: {r['status'].upper()} — {r['reason']}")
    return 1 if (r["status"] in ("drift", "unauthorised") and a.fail_on_drift) else 0


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd, timeout=300):
    """Run an external signing / verification tool. Tests replace this."""
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)  # myelin:ignore[NM-SAST-010] -- fixed argument list, no shell
    return r.returncode, (r.stdout + r.stderr).strip()


def _need(tool, why):
    if not shutil.which(tool):
        raise SystemExit(f"myelin artifact: {tool} is not installed here, but is needed to {why}")


def _signature(a, path):
    """Sign and/or verify one artifact with the signing tool the team already uses. verified is true only when the tool
    itself said so (exit 0)."""
    method = a.sign or a.verify_signature
    if not method:
        return {"method": "none", "identity": "", "verified": False}
    bundle = a.bundle or path + ".bundle"
    issuer = a.issuer or "https://token.actions.githubusercontent.com"
    if method == "cosign":
        _need("cosign", "sign or verify with cosign")
        if a.sign:
            rc, out = _run(["cosign", "sign-blob", "--yes", "--bundle", bundle, path])
            if rc:
                raise SystemExit(f"myelin artifact: cosign could not sign {os.path.basename(path)}: {out[-300:]}")
        if not a.identity:
            raise SystemExit("myelin artifact: --identity (who may sign, e.g. the workflow's identity) is required to verify a cosign signature")
        rc, out = _run(["cosign", "verify-blob", "--bundle", bundle, "--certificate-identity-regexp", a.identity,
                        "--certificate-oidc-issuer", issuer, path])
    elif method == "nuget":
        _need("dotnet", "verify a NuGet package signature")
        rc, out = _run(["dotnet", "nuget", "verify", path])
    elif method == "authenticode":
        if sys.platform == "win32":
            rc, out = _run(["powershell", "-NoProfile", "-Command",
                            f"if ((Get-AuthenticodeSignature -LiteralPath '{path}').Status -eq 'Valid') {{ exit 0 }} else {{ exit 1 }}"])
        else:
            _need("osslsigncode", "verify an Authenticode signature")
            rc, out = _run(["osslsigncode", "verify", "-in", path])
    elif method == "jarsigner":
        _need("jarsigner", "verify a signed JAR")
        rc, out = _run(["jarsigner", "-verify", path])
    elif method == "gpg":
        _need("gpg", "verify a GPG signature")
        rc, out = _run(["gpg", "--verify", a.bundle or path + ".asc", path])
    else:
        raise SystemExit(f"myelin artifact: unknown signature method {method}")
    if rc and a.require_signed:
        raise SystemExit(f"myelin artifact: {os.path.basename(path)} failed {method} verification: {out[-300:]}")
    return {"method": method, "identity": a.identity or "", "verified": rc == 0}


def cmd_artifact(a):
    files = _files(a.file)
    if not files:
        raise SystemExit("myelin artifact: --file matched nothing")
    if a.name and len(files) > 1:
        raise SystemExit("myelin artifact: --name works with a single --file")
    commit, bad = _commit(a), 0
    if not commit:
        raise SystemExit("myelin artifact: no commit (set --commit or run inside CI)")
    for path in files:
        name, sha = a.name or os.path.basename(path), _sha256_file(path)
        if a.action == "register":
            sig = _signature(a, path)
            r = _api(_server(a), "POST", "/api/v1/releases/artifacts",
                     {"repo": a.repo, "commit": commit, "name": name, "sha256": sha, "version": a.version, "size": os.path.getsize(path),
                      "signature": sig, "source": os.getenv("GITHUB_RUN_ID") and f"run {os.getenv('GITHUB_RUN_ID')}" or ""})
            state = f"signed ({sig['method']})" if sig["verified"] else "not signed"
            print(f"myelin artifact: registered {name} sha256:{sha[:12]} for {a.repo}@{commit[:12]} · {state} (id {r['id']})")
        else:
            r = _api(_server(a), "POST", "/api/v1/releases/artifacts/verify", {"repo": a.repo, "commit": commit, "name": name, "sha256": sha})
            rec = r.get("recorded")
            if not r["ok"]:
                print(f"myelin artifact: BLOCKED {name}: {r['reason']}", file=sys.stderr)
                bad += 1
            elif a.require_signed and not rec["signature"]["verified"]:
                print(f"myelin artifact: BLOCKED {name}: matches the build but was not signed", file=sys.stderr)
                bad += 1
            else:
                print(f"myelin artifact: {name} {r['reason']}")
    return 1 if bad else 0


def _manifest_items(a):
    items = []
    for spec in a.item or []:
        if "=" in spec:
            name, role = spec.rsplit("=", 1)
        else:
            name, role = spec, None
        for path in (_files([name]) or []):
            items.append({"name": os.path.basename(path), "sha256": _sha256_file(path), **({"role": role} if role else {})})
    for img in a.image or []:
        name, _, digest = img.partition("@")
        if not digest.startswith("sha256:"):
            raise SystemExit(f"myelin manifest: --image takes name@sha256:<digest>, got {img}")
        items.append({"name": name, "digest": digest, "role": "application"})
    return items


def cmd_manifest(a):
    commit = _commit(a)
    if not commit:
        raise SystemExit("myelin manifest: no commit (set --commit or run inside CI)")
    items = _manifest_items(a)
    if a.action == "create":
        r = _api(_server(a), "POST", "/api/v1/releases/manifests",
                 {"repo": a.repo, "commit": commit, "version": a.version or "", "items": items, "include_registered": not a.only_listed,
                  "source": os.getenv("GITHUB_RUN_ID") and f"run {os.getenv('GITHUB_RUN_ID')}" or ""})
        roles = sorted({i["role"] for i in r["items"]})
        print(f"myelin manifest: sealed {a.repo}@{commit[:12]} {r.get('version') or ''} — {len(r['items'])} items ({', '.join(roles)}) hash {r['hash']}")
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a") as fh:
                fh.write(f"manifest_hash={r['hash']}\n")
        return 0
    r = _api(_server(a), "POST", "/api/v1/releases/manifests/verify", {"repo": a.repo, "commit": commit, "items": items, "hash": a.hash or ""})
    if not r["ok"]:
        print(f"myelin manifest: BLOCKED — {r['reason']}", file=sys.stderr)
        return 1
    print(f"myelin manifest: {r['reason']}")
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as fh:
            fh.write(f"manifest_hash={r['manifest']['hash']}\n")
    return 0


def add_arguments(sub):
    q = sub.add_parser("quality", help="upload test results and code coverage for a commit (quality gate evidence)")
    q.add_argument("--repo", required=True); q.add_argument("--commit"); q.add_argument("--server")
    q.add_argument("--junit", action="append", help="JUnit XML report(s); globs allowed; repeat for several")
    q.add_argument("--coverage", action="append", help="Cobertura / JaCoCo XML, LCOV, coverage.py JSON or Istanbul json-summary")
    q.add_argument("--tests", type=int, help="test count when there is no JUnit report"); q.add_argument("--failed", type=int)
    q.add_argument("--coverage-percent", type=float, help="line coverage when there is no coverage report")
    q.add_argument("--sonar-status", help="Sonar quality gate status JSON (GET api/qualitygates/project_status)")
    t = sub.add_parser("pentest", help="record a penetration test result (manual or automated) for a repository")
    t.add_argument("--repo", required=True); t.add_argument("--commit"); t.add_argument("--version"); t.add_argument("--server")
    t.add_argument("--tester", required=True, help="person or firm that performed the test")
    t.add_argument("--result", required=True, choices=["pass", "fail"]); t.add_argument("--scope")
    for sev in ("critical", "high", "medium", "low"):
        t.add_argument(f"--{sev}", type=int, default=0, help=f"open {sev} findings left after retest")
    t.add_argument("--date", help="date performed (ISO 8601); default today")
    t.add_argument("--report", help="report file: only its SHA-256 is sent, as evidence of which report was reviewed")
    t.add_argument("--report-url", help="where the report is kept (document system link)")
    p = sub.add_parser("promote", help="promote a build to a stage through security, quality, pen-test and approval gates")
    p.add_argument("--repo", required=True); p.add_argument("--commit"); p.add_argument("--server")
    p.add_argument("--stage", required=True, help="stage name, e.g. qa or production")
    p.add_argument("--dast-target", help="DAST target that tested this build in the previous stage")
    p.add_argument("--wait", type=int, default=0, help="seconds to wait for approvals (0: do not wait)")
    p.add_argument("--poll", type=int, default=30, help="seconds between approval checks")
    p.add_argument("--note", help="note for approvers")
    p.add_argument("--dry-run", action="store_true", help="check the gate without recording the deployment")
    p.add_argument("--hotfix", action="store_true", help="expedited route for a production incident: every check runs, "
                                                         "the stage's hotfix approvals apply")
    p.add_argument("--hotfix-reason", help="incident or emergency change reference (required with --hotfix)")
    p.add_argument("--window-start", help="approved change window start (ISO 8601, UTC); approvals are bound to it")
    p.add_argument("--window-end", help="approved change window end (ISO 8601, UTC)")
    p.add_argument("--target", action="append", help="where it will be deployed, e.g. prod-azure; repeat. Approvals are bound to the targets")
    p.add_argument("--manifest-hash", help="hash of the manifest you are about to deploy (from `myelin manifest verify`); blocks if it was replaced")
    d = sub.add_parser("deployed", help="report a deployment's outcome after post-deploy checks (DORA metrics, change closure)")
    d.add_argument("--repo", required=True); d.add_argument("--commit"); d.add_argument("--server")
    d.add_argument("--stage", required=True); d.add_argument("--environment", help="target, e.g. prod-azure or prod-onprem")
    d.add_argument("--outcome", required=True, choices=["success", "failure", "rolled_back"])
    d.add_argument("--run-url", help="link to the pipeline run (default: the GitHub Actions run)"); d.add_argument("--note")
    d.add_argument("--artifact", help="version, image digest or package that was deployed (needed to roll back to it later)")
    d.add_argument("--rolled-back-to", help="commit restored (with --outcome rolled_back)")
    d.add_argument("--health-check", action="append", metavar="NAME=pass|fail", help="a post-deploy check your pipeline ran; repeat")
    d.add_argument("--probe", action="append", metavar="URL", help="health endpoint to probe after deploy; repeat")
    d.add_argument("--expect-status", type=int, default=200); d.add_argument("--watch-seconds", type=int, default=0,
                                                                              help="keep probing for this long (G6 watch window)")
    d.add_argument("--dir", help="directory that was deployed: its hash is recorded so later manual changes can be detected")
    d.add_argument("--exclude", action="append", help="file pattern to leave out of --dir (logs, caches); repeat")
    d.add_argument("--interval", type=int, default=30); d.add_argument("--max-failures", type=int, default=0,
                                                                       help="failed probes tolerated per URL")
    r = sub.add_parser("artifact", help="register or verify a build artifact that is not a container image (zip, NuGet, DACPAC ...)")
    r.add_argument("action", choices=["register", "verify"])
    r.add_argument("--repo", required=True); r.add_argument("--commit"); r.add_argument("--server")
    r.add_argument("--file", action="append", required=True, help="artifact file(s); globs allowed; repeat for several")
    r.add_argument("--name", help="name to record (default: the file name)"); r.add_argument("--version")
    r.add_argument("--sign", choices=["cosign"], help="sign the file now (cosign keyless sign-blob), then verify it")
    r.add_argument("--verify-signature", choices=["cosign", "nuget", "authenticode", "jarsigner", "gpg"],
                   help="verify a signature made earlier with the signing tool you already use")
    r.add_argument("--bundle", help="cosign bundle or detached signature file (default: <file>.bundle / <file>.asc)")
    r.add_argument("--identity", help="cosign: who may have signed (regular expression on the certificate identity)")
    r.add_argument("--issuer", help="cosign: OIDC issuer (default: GitHub Actions)")
    r.add_argument("--require-signed", action="store_true",
                   help="register: fail when the signature does not verify; verify: fail when the build was not signed")
    m = sub.add_parser("manifest", help="seal what a release consists of (application, database, infrastructure items and digests), "
                                         "or verify what you are about to deploy against it")
    m.add_argument("action", choices=["create", "verify"])
    m.add_argument("--repo", required=True); m.add_argument("--commit"); m.add_argument("--server"); m.add_argument("--version")
    m.add_argument("--item", action="append", metavar="FILE[=ROLE]", help="a file (globs allowed) and optionally its role: application, "
                   "database, infrastructure, configuration; repeat")
    m.add_argument("--image", action="append", metavar="NAME@sha256:DIGEST", help="a container image by digest; repeat")
    m.add_argument("--only-listed", action="store_true", help="create: do not add the artifacts already registered for the commit")
    m.add_argument("--hash", help="verify: the manifest hash that was approved")
    k = sub.add_parser("classify", help="G0: record an application's criticality, data classification, owner and threat-model review")
    k.add_argument("--repo", required=True); k.add_argument("--server")
    k.add_argument("--criticality", required=True, choices=["low", "medium", "high", "critical"])
    k.add_argument("--data", required=True, choices=["public", "internal", "confidential", "restricted"], help="data classification")
    k.add_argument("--owner", required=True, help="accountable application owner")
    k.add_argument("--threat-model-url"); k.add_argument("--threat-model-reviewed", help="date of the review (ISO 8601)")
    k.add_argument("--threat-model-reviewer"); k.add_argument("--notes")
    e = sub.add_parser("emergency", help="break-glass: let one commit go to a stage without approvals for a few hours (audited, reviewed afterwards)")
    e.add_argument("--repo", required=True); e.add_argument("--commit"); e.add_argument("--stage", required=True); e.add_argument("--server")
    e.add_argument("--reason", required=True, help="why this cannot wait for the normal approvals"); e.add_argument("--incident", required=True)
    e.add_argument("--hours", type=float, default=2, help="at most 4")
    g = sub.add_parser("github-posture", help="check GitHub settings that decide whether the gate can be bypassed")
    g.add_argument("--repo", required=True, help="owner/name"); g.add_argument("--settings", help="saved settings JSON instead of the API")
    g.add_argument("--out"); g.add_argument("--fail-on", default="high", choices=["none", "low", "medium", "high", "critical"])
    o = sub.add_parser("observe", help="report what is actually running on a target; it is compared with the last approved deployment")
    o.add_argument("--repo", required=True); o.add_argument("--environment", required=True); o.add_argument("--server")
    o.add_argument("--stage"); o.add_argument("--commit", help="commit the running build reports (version endpoint, assembly info)")
    o.add_argument("--dir", help="deployed directory to hash"); o.add_argument("--exclude", action="append")
    o.add_argument("--item", action="append", help="package file(s) on the server to hash by name; repeat"); o.add_argument("--source")
    o.add_argument("--fail-on-drift", action="store_true", help="exit 1 when the target differs from what was approved")
    g = sub.add_parser("last-good", help="the version to roll back to: the last successful, healthy deployment of a stage")
    g.add_argument("--repo", required=True); g.add_argument("--stage", default="production"); g.add_argument("--server")
    g.add_argument("--environment"); g.add_argument("--commit"); g.add_argument("--exclude", help="commit to skip (default: this build's)")
    g.add_argument("--format", choices=["json", "commit", "artifact"], default="json")


COMMANDS = {"quality": cmd_quality, "pentest": cmd_pentest, "promote": cmd_promote, "deployed": cmd_deployed, "last-good": cmd_last_good, "artifact": cmd_artifact, "manifest": cmd_manifest, "observe": cmd_observe, "classify": cmd_classify, "github-posture": cmd_github_posture, "emergency": cmd_emergency}

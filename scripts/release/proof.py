#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release proof: what a customer can check about a release without trusting us.

Runs RAT Flea DevSec on its own source tree and writes the evidence that is published beside the signed images:

  self-scan-<version>.json     summary of the scan of this release: counts, coverage, what was not examined, tool versions
  openvex-<version>.json       OpenVEX statements for every dependency vulnerability the scan reported (VEX-compatible)
  RELEASE-PROOF-<version>.md   the same, in plain language, with the commands that verify the signatures

The release workflow signs these files and attaches them to the release. Nothing here is a claim that cannot be re-run:
the scan can be repeated by anyone with `myelin scan .` on the tagged source.

  python scripts/release/proof.py 1.10.0 --out dist [--results myelin.json] [--commit SHA] [--repository owner/name]
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "engine"))

SEVERITIES = ("critical", "high", "medium", "low", "info")


def run_scan(results_path: str, sarif_path: str | None = None) -> None:
    """Scan this repository with the bundled rules only, so the result does not depend on what the runner has installed."""
    cmd = [sys.executable, os.path.join(ROOT, "cli", "myelin.py"), "scan", ROOT, "--builtin-only", "--policy",
           os.path.join(ROOT, "policies", "myelin-policy.yaml"), "--json", results_path, "--fail-on", "never"]
    if sarif_path:
        cmd += ["--sarif", sarif_path]
    subprocess.run(cmd, check=True, cwd=ROOT, stdout=subprocess.DEVNULL)


def excluded_paths() -> list[str]:
    """Paths the self-scan leaves out (demonstration apps, test vectors, sample data), exactly as committed."""
    try:
        with open(os.path.join(ROOT, ".myelinignore"), encoding="utf-8") as fh:
            return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def advisory_status(res: dict) -> dict:
    intel = res.get("intelligence") or {}
    sources = list(intel.get("sources") or [])
    osv = bool({"OSV", "OSV offline export"} & set(sources))
    return {"sources": sources, "osv_reached": osv, "errors": list(intel.get("errors") or [])[:6]}


def summarise(res: dict, version: str, commit: str, repository: str, now: datetime) -> dict:
    from myelin_engine import coverage
    findings = [f for f in res.get("findings", []) if f.get("engine") != "meta"]
    open_ = [f for f in findings if f.get("status") != "suppressed"]
    by_sev = {s: sum(1 for f in open_ if f.get("severity") == s) for s in SEVERITIES}
    by_engine: dict[str, int] = {}
    for f in open_:
        by_engine[f["engine"]] = by_engine.get(f["engine"], 0) + 1
    cov = coverage.brief(res.get("coverage"))
    decision = res.get("decision") or {}
    rank = {k: i for i, k in enumerate(SEVERITIES)}
    top = sorted(open_, key=lambda f: (rank.get(f.get("severity"), 9), f.get("file") or ""))[:5]
    return {
        "product": "RAT Flea DevSec", "version": version, "commit": commit, "repository": repository,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scan": {"components": res.get("components", 0), "duration_s": res.get("duration_s"),
                 "tools": res.get("tools", []), "mode": "bundled rules only (no external scanners)",
                 "left_out": excluded_paths(), "advisories": advisory_status(res)},
        "findings": {"open": len(open_), "by_severity": by_sev, "by_engine": by_engine,
                     "highest": [{"severity": f.get("severity"), "title": f.get("title", "")[:90],
                                  "where": f.get("file") or ""} for f in top],
                     "suppressed_with_evidence": len(findings) - len(open_)},
        "policy": {"name": decision.get("policy"), "decision": decision.get("decision"),
                   "blocking": decision.get("blocking") if isinstance(decision.get("blocking"), int)
                   else len(decision.get("blocking") or [])},
        "coverage": {"examined": cov["complete"], "partly_examined": cov["partial"], "not_examined": cov["not_assessed"],
                     "areas": [{"area": r["label"], "status": r["status"], "detail": r["examined"] or r["reason"]}
                               for r in cov["rows"]],
                     "not_performed": [o["type"] for o in cov["outside_scope"]]},
    }


def openvex(res: dict, version: str, repository: str, now: datetime) -> dict:
    from myelin_engine import vex
    fs = [f for f in res.get("findings", []) if f.get("engine") in ("sca", "container")]
    doc = vex.openvex(fs, f"pkg:github/{repository or 'sudheerkumard/nervve-devsecops'}@{version}",
                      author="RAT Flea DevSec release pipeline", now=now)
    return doc


def markdown(s: dict, vex_statements: int, repository: str) -> str:
    v, f, c = s["version"], s["findings"], s["coverage"]
    sev = ", ".join(f"{n} {k}" for k, n in f["by_severity"].items() if n) or "none"
    rows = "\n".join(f"| {a['area']} | {a['status'].replace('_', ' ')} | {a['detail']} |" for a in c["areas"])
    repo = repository or "<owner>/<repository>"
    adv = s["scan"]["advisories"]
    adv_line = ("Vulnerability data: " + ", ".join(adv["sources"]) + "." if adv["osv_reached"] else
                "**The OSV advisory database could not be reached for this scan, so the dependency vulnerability list below is "
                "incomplete.** Sources used: " + (", ".join(adv["sources"]) or "none") + ".")
    top = "\n".join(f"- {h['severity']}: {h['title']}" + (f" (`{h['where']}`)" if h["where"] else "") for h in f["highest"]) \
        or "- none"
    left = ", ".join(f"`{p}`" for p in s["scan"]["left_out"]) or "nothing"
    return f"""# Release proof: RAT Flea DevSec {v}

RAT Flea DevSec Product designed and developed by Sudheer Kumar.

Generated {s['generated_at']} for commit `{s['commit'] or 'n/a'}`. Everything below can be repeated on the tagged source.

## What we found when we scanned ourselves

{f['open']} open finding{'s' if f['open'] != 1 else ''} ({sev}). {f['suppressed_with_evidence']} further result{'s were' if f['suppressed_with_evidence'] != 1 else ' was'} suppressed with written evidence in the source.
The release policy decision was **{(s['policy']['decision'] or 'not recorded').upper()}**.
The scan used the bundled rules only (no external scanners), so it can be reproduced with `myelin scan .`.
{adv_line}

Highest-severity open findings:

{top}

Left out of the scan, as committed in `.myelinignore`: {left}. These are the intentionally vulnerable demonstration
applications, security test vectors, fictional sample data and generated output.

## What the scan examined and what it did not

{c['examined']} area{'s' if c['examined'] != 1 else ''} fully examined, {c['partly_examined']} partly, {c['not_examined']} not examined.

| Area | Status | Detail |
|---|---|---|
{rows}

Not performed by any scan: {", ".join(c['not_performed'])}.

## Files published with this release

| File | What it is |
|---|---|
| `self-scan-{v}.json` | The summary behind this page, machine-readable. |
| `self-scan-{v}.sarif` | Every result of the scan, in SARIF. |
| `openvex-{v}.json` | OpenVEX statements for the {vex_statements} dependency vulnerabilit{'ies' if vex_statements != 1 else 'y'} the scan reported. An empty list means none were reported by the sources named above at the scan time. |
| `nerve-myelin-{v}.sbom.cdx.json` | CycloneDX SBOM of the released container image. |
| `SHA256SUMS` | Checksums of every file in the release. |
| `*.sigstore.json` | A signature bundle for each file above. |

## Check it yourself

Container image signature (keyless, bound to the release workflow):

```bash
IMAGE=ghcr.io/<owner>/nerve-myelin:{v}
IDENTITY='https://github.com/{repo}/.github/workflows/release.yml@refs/tags/v{v}'
cosign verify "$IMAGE" --certificate-identity "$IDENTITY" --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The SBOM and the OpenVEX file are also attached to the image as signed statements; the release files below carry the same
documents with their own signatures.

Release files:

```bash
sha256sum -c SHA256SUMS
cosign verify-blob self-scan-{v}.json --bundle self-scan-{v}.json.sigstore.json \\
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify self-scan-{v}.json --repo {repo}
```

Build provenance is attached to the image by the build and can be read with
`docker buildx imagetools inspect "$IMAGE" --format '{{{{json .Provenance}}}}'`.
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("version")
    ap.add_argument("--out", default="dist")
    ap.add_argument("--results", help="saved `myelin scan --json` output; the scan is run when omitted")
    ap.add_argument("--commit", default=os.getenv("GITHUB_SHA", ""))
    ap.add_argument("--repository", default=os.getenv("GITHUB_REPOSITORY", ""))
    ap.add_argument("--allow-incomplete", action="store_true",
                    help="publish even when the advisory database was unreachable (the proof then says so)")
    a = ap.parse_args()
    now = datetime.now(timezone.utc)
    results = a.results
    os.makedirs(a.out, exist_ok=True)
    if not results:
        results = os.path.join(tempfile.mkdtemp(prefix="myelin-proof-"), "myelin.json")
        run_scan(results, os.path.join(a.out, f"self-scan-{a.version}.sarif"))
    with open(results, encoding="utf-8") as fh:
        res = json.load(fh)
    os.makedirs(a.out, exist_ok=True)
    summary = summarise(res, a.version, a.commit, a.repository, now)
    vex_doc = openvex(res, a.version, a.repository, now)
    for name, doc in ((f"self-scan-{a.version}.json", summary), (f"openvex-{a.version}.json", vex_doc)):
        with open(os.path.join(a.out, name), "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
    with open(os.path.join(a.out, f"RELEASE-PROOF-{a.version}.md"), "w", encoding="utf-8") as fh:
        fh.write(markdown(summary, len(vex_doc["statements"]), a.repository))
    if not summary["scan"]["advisories"]["osv_reached"] and not a.allow_incomplete:
        print("the OSV advisory database was not reachable, so the proof would understate vulnerabilities; "
              "re-run with network access (or --allow-incomplete to publish it with that stated)", file=sys.stderr)
        return 3
    print(f"release proof for {a.version}: {summary['findings']['open']} open findings, "
          f"{len(vex_doc['statements'])} VEX statements, written to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

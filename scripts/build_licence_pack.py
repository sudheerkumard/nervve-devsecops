#!/usr/bin/env python3
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Build the offline licence database (licences.json.gz) for the advisory pack.

For each ecosystem it reads the most-used packages, with their declared licence, from the public ecosyste.ms package
index (https://packages.ecosyste.ms, CC BY-SA 4.0 metadata) and keeps the licences that are valid SPDX expressions.

    python3 scripts/build_licence_pack.py DEST_DIR [--top 5000] [--ecosystems nuget,npm,...]

Environment: LICENCE_TOP (packages per ecosystem, default 5000), ECOSYSTEMS_URL (index base URL).
The build never fails because the index is unreachable: what was fetched is written, and scans fall back to package
registry lookups when online.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# Loaded as plain modules (not through the myelin_engine package) so the image build stage only needs these two files.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "engine", "myelin_engine"))
import license_policy  # noqa: E402
import licence_db  # noqa: E402

BASE = os.environ.get("ECOSYSTEMS_URL", "https://packages.ecosyste.ms/api/v1").rstrip("/")
UA = "RAT-Flea-DevSec-licence-pack/1 (+https://github.com/sudheerkumard/nervve-devsecops)"
# our ecosystem name -> ecosyste.ms registry name
REGISTRIES = {"nuget": "nuget.org", "npm": "npmjs.org", "pypi": "pypi.org", "maven": "repo1.maven.org",
              "go": "proxy.golang.org", "cargo": "crates.io", "rubygems": "rubygems.org", "composer": "packagist.org",
              "hex": "hex.pm", "pub": "pub.dev"}
PER_PAGE = 100


def _get(url: str, tries: int = 4):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - fixed https base URL
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (400, 404, 422):
                return None
            time.sleep(5 * (i + 1) if e.code != 429 else 30 * (i + 1))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            time.sleep(5 * (i + 1))
    return None


def spdx_of(pkg: dict) -> str | None:
    """The package's licence as one SPDX expression, or None when it is missing or ambiguous."""
    raw = str(pkg.get("licenses") or "").strip()
    norm = [x for x in (pkg.get("normalized_licenses") or []) if isinstance(x, str) and x and x.lower() != "other"]
    for cand in ([raw] if raw else []) + ([norm[0]] if len(norm) == 1 else []):
        n = license_policy.normalise(cand)
        expr = n.get("expression")
        if not expr:
            continue
        try:
            license_policy._Parser(expr).parse()
        except license_policy.LicenseExpressionError:
            continue
        if " " in expr and not any(op in expr.upper().split() for op in ("AND", "OR", "WITH")):
            continue                                       # free text such as "see LICENSE file"
        return expr
    return None


def fetch(eco: str, top: int) -> dict:
    reg = REGISTRIES[eco]
    pages = max(1, -(-top // PER_PAGE))
    out: dict[str, str] = {}
    for sort in ("downloads", "dependent_packages_count"):
        def page(n, sort=sort):
            q = urllib.parse.urlencode({"sort": sort, "order": "desc", "per_page": PER_PAGE, "page": n})
            return _get(f"{BASE}/registries/{urllib.parse.quote(reg)}/packages?{q}")
        first = page(1)
        if not isinstance(first, list) or not first:
            continue
        with ThreadPoolExecutor(max_workers=4) as ex:
            rest = list(ex.map(page, range(2, pages + 1)))
        for batch in [first] + rest:
            for pkg in batch if isinstance(batch, list) else []:
                name = pkg.get("name") if isinstance(pkg, dict) else None
                lic = spdx_of(pkg) if name else None
                if lic:
                    out.setdefault(licence_db.key(eco, name), lic)
        if out:
            break
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("dest")
    ap.add_argument("--top", type=int, default=int(os.environ.get("LICENCE_TOP", "5000")))
    ap.add_argument("--ecosystems", default=",".join(REGISTRIES))
    a = ap.parse_args(argv)
    ecos = [e.strip() for e in a.ecosystems.split(",") if e.strip() in REGISTRIES]
    data, counts = {}, {}
    for eco in ecos:
        t = time.monotonic()
        data[eco] = fetch(eco, a.top)
        counts[eco] = len(data[eco])
        print(f"  licences {eco:9s} {counts[eco]:6d} packages ({time.monotonic() - t:.0f}s)", flush=True)
    data = {k: v for k, v in data.items() if v}
    if not data:
        print("licence index unreachable: no offline licence database written (scans use registries when online)")
        return 0
    os.makedirs(a.dest, exist_ok=True)
    doc = {"format": 1, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "source": "ecosyste.ms package index (latest release licence of the most-used packages)", "ecosystems": data}
    with gzip.open(os.path.join(a.dest, licence_db.FILE), "wt", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"), sort_keys=True)
    print(f"{sum(counts.values())} package licences -> {os.path.join(a.dest, licence_db.FILE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

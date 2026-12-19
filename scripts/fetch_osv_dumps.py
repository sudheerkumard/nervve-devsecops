# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Fast source for the application-package advisories: one zip per ecosystem from the OSV project's public dumps.

    python scripts/fetch_osv_dumps.py /tmp/osv            # downloads and unpacks
    python scripts/fetch_osv_dumps.py /tmp/osv --from-dir ./zips   # unpack zips you already have (offline)

The result is laid out the way ``build_advisory_pack.py`` reads it (``advisories/github-reviewed/<ecosystem>/``), so
the pack is built from a few hundred megabytes of downloads instead of cloning whole advisory repositories. The OSV
dumps also carry the Go, Python and Rust advisory databases and the OpenSSF malicious-package reports, which the pack
builder routes to the right format by id. Each download is checked as a valid zip and retried; one failed ecosystem
is reported and skipped rather than failing the build (``--strict`` makes it fail).
"""
import argparse
import os
import sys
import time
import urllib.request
import zipfile

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ["npm", "PyPI", "Maven", "NuGet", "Go", "Packagist", "RubyGems", "crates.io", "Hex", "Pub"]


def _download(url: str, dest: str, tries: int = 4) -> None:
    for n in range(1, tries + 1):
        try:
            with urllib.request.urlopen(url, timeout=120) as r, open(dest, "wb") as fh:   # noqa: S310 - fixed https host
                while chunk := r.read(1 << 20):
                    fh.write(chunk)
            if not zipfile.is_zipfile(dest):
                raise OSError("not a zip file")
            return
        except OSError:
            if n == tries:
                raise
            time.sleep(n * 5)


def unpack(zip_path: str, out_dir: str) -> int:
    n = 0
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if "/" in name or "\\" in name or ".." in name or not name.endswith(".json"):
                continue                                         # the dumps are flat; never trust paths in an archive
            if True:
                with z.open(name) as src, open(os.path.join(out_dir, name), "wb") as dst:
                    dst.write(src.read())
                n += 1
    return n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--from-dir", help="use <dir>/<ecosystem>.zip instead of downloading")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(argv)
    failed = []
    for eco in ECOSYSTEMS:
        out = os.path.join(a.out, "advisories", "github-reviewed", eco.replace("/", "_"))
        tmp = os.path.join(a.out, f".{eco}.zip")
        try:
            if a.from_dir:
                tmp = os.path.join(a.from_dir, f"{eco}.zip")
            else:
                os.makedirs(a.out, exist_ok=True)
                _download(f"{BASE}/{eco}/all.zip", tmp)
            print(f"{eco}: {unpack(tmp, out)} records")
        except (OSError, zipfile.BadZipFile) as e:
            failed.append(eco)
            print(f"{eco}: skipped ({e})", file=sys.stderr)
        finally:
            if not a.from_dir and os.path.exists(tmp):
                os.remove(tmp)
    return 1 if failed and (a.strict or len(failed) == len(ECOSYSTEMS)) else 0


if __name__ == "__main__":
    sys.exit(main())

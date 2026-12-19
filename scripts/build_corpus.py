# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Build the component corpus (file-hash signatures and snippet fingerprints) used by the scanner.

    # installed Python packages on this machine (no network)
    python scripts/build_corpus.py --out corpus.sqlite --installed

    # releases from the public registries, from a list of names (one per line, optionally name@version)
    python scripts/build_corpus.py --out corpus.sqlite --registry pypi --names top-pypi.txt --versions 3
    python scripts/build_corpus.py --out corpus.sqlite --registry npm --names top-npm.txt --versions 3
    python scripts/build_corpus.py --out corpus.sqlite --registry crates --names crates.txt --versions 2
    python scripts/build_corpus.py --out corpus.sqlite --registry maven --names coords.txt   # group:artifact[:version]

    # a folder of unpacked releases named ecosystem__name__version
    python scripts/build_corpus.py --out corpus.sqlite --dir releases/

Put the result at ``engine/myelin_engine/data/component_corpus.sqlite`` or point ``MYELIN_CORPUS`` at it. The corpus
only grows: running again adds releases it does not have yet. Each archive is downloaded into memory,
hashed and fingerprinted, then dropped. Archive members with absolute or parent paths are skipped.
"""
import argparse
import io
import json
import os
import sys
import tarfile
import time
import urllib.request
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "engine"))
from myelin_engine import corpus, licence_scan, signatures, snippet  # noqa: E402

CODE = snippet.SOURCE_EXT
MAX_ARCHIVE = 80_000_000


def _get(url: str, tries: int = 3) -> bytes:
    for n in range(1, tries + 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "myelin-corpus"}), timeout=60) as r:  # noqa: S310
                return r.read(MAX_ARCHIVE + 1)
        except OSError:
            if n == tries:
                raise
            time.sleep(n * 3)


def _safe(name: str) -> bool:
    return bool(name) and not name.startswith(("/", "\\")) and ".." not in name.replace("\\", "/").split("/")


def read_archive(data: bytes, url: str):
    """Yield (relative path, bytes) for the files of a zip, jar, whl or tar archive."""
    if url.endswith((".whl", ".zip", ".jar", ".egg")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                if not i.is_dir() and _safe(i.filename) and i.file_size < 2_000_000:
                    yield i.filename, z.read(i)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
            for m in t:
                if m.isfile() and _safe(m.name) and m.size < 2_000_000:
                    f = t.extractfile(m)
                    if f:
                        yield m.name.split("/", 1)[-1] if "/" in m.name else m.name, f.read()


def add_release(cp, eco, name, version, files, licence=None):
    """files: iterable of (path, bytes). Returns the number of files indexed (0 when the release was already present)."""
    files = list(files)
    if not licence:
        for p, b in files:
            if licence_scan.LICENCE_FILE.match(os.path.basename(p)):
                licence = licence_scan.identify(b.decode("utf-8", "replace")) or licence
                if licence:
                    break
    cid = cp.add_component(eco, name, version, licence)
    if cid is None:
        return 0
    cp.add_files(cid, [signatures.file_hash(b) for _, b in files])
    fps = set()
    for p, b in files:
        if os.path.splitext(p)[1].lower() in CODE:
            fps |= snippet.index_text(b.decode("utf-8", "replace"))
    cp.add_fingerprints(cid, fps)
    return len(files)


# ---- sources
def from_installed(cp):
    import importlib.metadata as md
    n = 0
    for dist in md.distributions():
        name, version = dist.metadata.get("Name"), dist.version
        if not name or not version or not dist.files:
            continue
        files = []
        for f in dist.files:
            p = str(f)
            if _safe(p) and not p.endswith((".pyc", ".so", ".pyd")) and ".dist-info" not in p:
                try:
                    full = dist.locate_file(f)
                    if full.is_file() and full.stat().st_size < 2_000_000:
                        files.append((p, full.read_bytes()))
                except OSError:
                    continue
        lic = (dist.metadata.get("License-Expression") or "").strip() or None
        if not lic:
            cls = [c for c in dist.metadata.get_all("Classifier") or [] if c.startswith("License :: OSI Approved ::")]
            lic = _spdx_from_classifier(cls[0]) if cls else None
        if files and add_release(cp, "pypi", name.lower().replace("_", "-"), version, files, lic):
            n += 1
    return n


def _spdx_from_classifier(c: str):
    t = c.lower()
    for key, spdx in (("mit", "MIT"), ("apache", "Apache-2.0"), ("bsd", "BSD-3-Clause"), ("isc", "ISC"), ("mozilla", "MPL-2.0"),
                      ("gnu affero", "AGPL-3.0-only"), ("gnu lesser", "LGPL-3.0-only"), ("gnu general public license v3", "GPL-3.0-only"),
                      ("gnu general public license v2", "GPL-2.0-only")):
        if key in t:
            return spdx
    return None


def _names(path):
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#"):
            yield line


def from_registry(cp, eco, names_file, versions):
    n = 0
    for entry in _names(names_file):
        name, _, want = entry.partition("@") if eco != "maven" else (entry, "", "")
        try:
            for version, url, lic in _releases(eco, name, want, versions):
                data = _get(url)
                if len(data) > MAX_ARCHIVE:
                    continue
                n += 1 if add_release(cp, eco, name, version, read_archive(data, url), lic) else 0
        except (OSError, ValueError, KeyError, zipfile.BadZipFile, tarfile.TarError) as e:
            print(f"skipped {eco}/{entry}: {e}", file=sys.stderr)
        cp.db.commit()
    return n


def _releases(eco, name, want, versions):
    if eco == "pypi":
        doc = json.loads(_get(f"https://pypi.org/pypi/{name}/json"))
        lic = (doc["info"].get("license_expression") or "").strip() or None
        vs = [want] if want else sorted(doc["releases"], key=lambda v: [int(x) if x.isdigit() else 0 for x in v.replace("-", ".").split(".")])[-versions:]
        for v in vs:
            files = doc["releases"].get(v) or []
            f = next((x for x in files if x["packagetype"] == "sdist"), None) or next((x for x in files if x["packagetype"] == "bdist_wheel"), None)
            if f:
                yield v, f["url"], lic
    elif eco == "npm":
        doc = json.loads(_get(f"https://registry.npmjs.org/{name.replace('/', '%2f')}"))
        vs = [want] if want else list(doc["versions"])[-versions:]
        for v in vs:
            d = doc["versions"][v]
            lic = d.get("license") if isinstance(d.get("license"), str) else None
            yield v, d["dist"]["tarball"], lic
    elif eco == "crates":
        doc = json.loads(_get(f"https://crates.io/api/v1/crates/{name}"))
        vs = [want] if want else [v["num"] for v in doc["versions"] if not v["yanked"]][:versions]
        lic = {v["num"]: v.get("license") for v in doc["versions"]}
        for v in vs:
            yield v, f"https://static.crates.io/crates/{name}/{name}-{v}.crate", lic.get(v)
    elif eco == "maven":
        g, a, *v = name.split(":")
        base = f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}"
        vs = v or [x for x in (r.split("<")[0] for r in _get(base + "/maven-metadata.xml").decode().split("<version>")[1:])][-versions:]
        for ver in vs:
            yield ver, f"{base}/{ver}/{a}-{ver}-sources.jar", None


def from_dir(cp, root):
    n = 0
    for d in sorted(os.listdir(root)):
        parts = d.split("__")
        if len(parts) != 3:
            continue
        files = []
        for dp, _, fns in os.walk(os.path.join(root, d)):
            for fn in fns:
                p = os.path.join(dp, fn)
                if os.path.getsize(p) < 2_000_000:
                    files.append((os.path.relpath(p, os.path.join(root, d)).replace("\\", "/"), open(p, "rb").read()))
        n += 1 if add_release(cp, *parts, files) else 0
    return n


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--installed", action="store_true")
    ap.add_argument("--dir")
    ap.add_argument("--registry", choices=["pypi", "npm", "crates", "maven"])
    ap.add_argument("--names")
    ap.add_argument("--versions", type=int, default=2)
    a = ap.parse_args(argv)
    cp = corpus.Corpus(a.out, write=True)
    added = 0
    if a.installed:
        added += from_installed(cp)
    if a.dir:
        added += from_dir(cp, a.dir)
    if a.registry:
        if not a.names:
            ap.error("--registry needs --names")
        added += from_registry(cp, a.registry, a.names, a.versions)
    cp.close()
    st = corpus.Corpus(a.out).stats()
    print(f"added {added} releases; corpus now has {st['components']} releases, {st['files']} file signatures, {st['fingerprints']} fingerprints")


if __name__ == "__main__":
    main()

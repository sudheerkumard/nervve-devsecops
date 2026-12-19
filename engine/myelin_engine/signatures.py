# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Identifying a library from the files it is made of, with no package manager involved.

A copied or vendored library has no manifest, but its files are byte-for-byte the files of a published release. Every
file of a folder is hashed (line endings normalised) and looked up in the corpus. The votes are weighted by how
informative a file is:

    weight(file) = log(N / df)        N components in the corpus, df components that contain this exact file

A licence file or an empty ``__init__.py`` appears in thousands of releases and counts for almost nothing; a source
file that exists in exactly one release counts a lot, which is also how the *version* is told apart. For each
component the evidence is

    purity   = matched weight / weight of every hashable file in the folder    (is the folder this library?;
                a file the corpus has never seen counts as one typical file)
    coverage = matched files / files in that release                           (is the whole release here?)

A folder is reported when it has at least three informative files and purity of 0.6 or more; the version is the
release with the highest matched weight, and close alternatives are listed rather than hidden.
"""
from __future__ import annotations

import hashlib
import math
import os

from . import corpus

SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", "obj", "bin", ".tox", ".idea"}
MAX_FILE = 2_000_000
MIN_FILES, MIN_PURITY = 3, 0.6


def file_hash(data: bytes) -> bytes:
    """SHA-256 of the content with Windows line endings normalised, so a checkout on any platform matches."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).digest()


def _folder_files(root: str):
    """(folder relative path, {file: hash}) for every folder that holds at least MIN_FILES files."""
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        hs = {}
        for fn in files:
            p = os.path.join(d, fn)
            try:
                if os.path.getsize(p) <= MAX_FILE and not os.path.islink(p):
                    with open(p, "rb") as fh:
                        hs[fn] = file_hash(fh.read())
            except OSError:
                continue
        if len(hs) >= MIN_FILES:
            rel = os.path.relpath(d, root).replace("\\", "/")
            yield ("" if rel == "." else rel), hs


def identify_folder(cp: corpus.Corpus, hashes: dict[str, bytes]) -> dict | None:
    """The best component for one folder's files, or None."""
    owners = cp.file_owners(list(set(hashes.values())))
    if not owners:
        return None
    n = cp.component_count()
    wt = {h: math.log(n / len(set(c))) for h, c in owners.items()}
    known = sorted(wt[h] for h in hashes.values() if h in wt)
    typical = known[len(known) // 2] if known else 0.0                      # an unknown file counts as one typical file
    total = sum(wt[h] for h in hashes.values() if h in wt) + typical * sum(1 for h in hashes.values() if h not in wt)
    score: dict[int, float] = {}
    count: dict[int, int] = {}
    for h, cids in owners.items():
        k = sum(1 for x in hashes.values() if x == h)
        for cid in set(cids):
            score[cid] = score.get(cid, 0.0) + wt[h] * k
            count[cid] = count.get(cid, 0) + k
    if not score or total <= 0:
        return None
    ranked = sorted(score.items(), key=lambda kv: -kv[1])
    cid, s = ranked[0]
    informative = sum(1 for h in hashes.values() if wt.get(h, 0) > 0.1 and cid in owners.get(h, []))
    purity = s / total
    if informative < MIN_FILES or purity < MIN_PURITY:
        return None
    comp = cp.component(cid)
    same = [c for c, v in ranked[1:4] if v >= 0.9 * s]
    alts = [cp.component(c) for c in same]
    return {**comp, "purity": round(purity, 3), "coverage": round(count[cid] / max(1, comp.get("files") or 1), 3),
            "matched_files": count[cid], "alternatives": [f"{a['name']}@{a['version']}" for a in alts]}


def components(root: str, known: set | None = None) -> list[dict]:
    """Components found by their files. ``known`` holds (ecosystem, name) already declared elsewhere, to avoid repeats."""
    if not corpus.available():
        return []
    cp = corpus.Corpus()
    out, seen = [], set(known or ())
    try:
        for rel, hs in _folder_files(root):
            hit = identify_folder(cp, hs)
            if not hit or (hit["ecosystem"], hit["name"]) in seen:
                continue
            seen.add((hit["ecosystem"], hit["name"]))
            ecosystem = hit["ecosystem"]
            out.append({"ecosystem": ecosystem, "name": hit["name"], "version": hit["version"], "scope": "required",
                        "file": rel or ".", "license": hit.get("licence") or "unknown", "detection": "signature",
                        "via": f"identified by its files ({hit['matched_files']} matched, {round(hit['purity'] * 100)}% of the folder)"
                               + (f"; the version could also be {', '.join(hit['alternatives'])}" if hit["alternatives"] else ""),
                        "purl": f"pkg:{ecosystem}/{hit['name'].replace(':', '/')}@{hit['version']}"})
    finally:
        cp.close()
    return out

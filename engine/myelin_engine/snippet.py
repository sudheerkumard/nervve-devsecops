# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Finding open-source code that was copied into a file, even when it was edited, renamed or reformatted.

The method is document fingerprinting by winnowing:

1. Source is reduced to a stream of tokens. Comments and whitespace go; every identifier becomes ``I``, every number
   ``N`` and every string ``S``; keywords and operators stay. A copy with renamed variables and different formatting
   gives the same stream.
2. Every run of K = 15 tokens is hashed. From each window of W = 10 consecutive hashes the smallest is kept (the
   rightmost on ties). The kept hashes are the file's fingerprint.
3. Winnowing guarantees that any piece shared by two files that is at least K + W - 1 = 24 tokens long yields at least
   one common fingerprint, and keeps only about 2 / (W + 1) of the hashes.

A fingerprint is useful only if it points at a few places. Fingerprints held by five or more components are dropped as
boilerplate, remaining ones are weighted ``1 / (components holding it)``, and a file is reported against a component
only when its matches span at least 80 consecutive tokens and cover at least 15 percent of the file. The match is
evidence, not a verdict: it says the code looks like code from that release, and the licence of that release is what
matters for the finding.
"""
from __future__ import annotations

import hashlib
import os
import re

from . import corpus

K, W = 15, 10
MIN_SPAN, MIN_SHARE, MAX_HOLDERS = 80, 0.15, 5
SOURCE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb",
              ".php", ".swift", ".scala", ".sh", ".lua", ".pl", ".dart", ".ex", ".exs"}
SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", "obj", "bin", ".tox", ".idea"}
KEYWORDS = set("""abstract and as assert async await break case catch char class const continue def default defer del do double
elif else enum except export extends false final finally float fn for from func function go goto if impl implements import in
instanceof int interface is lambda let long loop match mod mut namespace new nil none not null or package pass private
protected pub public raise return self short static struct super switch synchronized this throw throws trait true try type
typeof unsafe use var void volatile where while with yield""".split())
_TOKEN = re.compile(r'''//[^\n]*|/\*.*?\*/|\#[^\n]*|"""(?:.|\n)*?"""|\'\'\'(?:.|\n)*?\'\'\'|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`'''
                    r'''|(?P<num>\b\d[\w.]*)|(?P<id>[A-Za-z_$][\w$]*)|(?P<op>[^\s\w])''', re.S)


def tokens(text: str) -> list[tuple[str, int]]:
    """(normalised token, character offset); comments are dropped."""
    out = []
    for m in _TOKEN.finditer(text[:1_500_000]):
        if m.group("num"):
            out.append(("N", m.start()))
        elif m.group("id"):
            w = m.group("id")
            out.append((w if w in KEYWORDS else "I", m.start()))
        elif m.group("op"):
            out.append((m.group("op"), m.start()))
        else:
            t = m.group(0)
            if t[:2] in ("//", "/*") or (t.startswith("#") and not t.startswith('#"')):
                continue
            out.append(("S", m.start()))
    return out


def _h(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode(), digest_size=8).digest(), "big", signed=True)


def fingerprints(text: str) -> list[tuple[int, int, int]]:
    """Winnowed (hash, first token index, last token index) triples for a file, in order of position."""
    toks = [t for t, _ in tokens(text)]
    n = len(toks)
    if n < K + W:
        return []
    hs = [_h(" ".join(toks[i:i + K])) for i in range(n - K + 1)]
    picked: dict[int, tuple[int, int, int]] = {}
    for i in range(len(hs) - W + 1):
        win = hs[i:i + W]
        m = min(win)
        j = i + (W - 1 - win[::-1].index(m))                 # rightmost minimum
        picked[j] = (m, j, j + K - 1)
    return [picked[j] for j in sorted(picked)]


def index_text(text: str) -> set[int]:
    return {h for h, _, _ in fingerprints(text)}


def match_file(cp: corpus.Corpus, text: str) -> list[dict]:
    """Components whose code this file shares, strongest first."""
    fps = fingerprints(text)
    if not fps:
        return []
    owners = cp.fp_owners(sorted({h for h, _, _ in fps}))
    per: dict[int, list[tuple[int, int]]] = {}
    for h, a, b in fps:
        holders = set(owners.get(h, ()))
        if not holders or len(holders) >= MAX_HOLDERS:
            continue
        for cid in holders:
            per.setdefault(cid, []).append((a, b))
    total_tokens = max(1, len(tokens(text)))
    out = []
    for cid, spans in per.items():
        spans.sort()
        runs, cur = [], list(spans[0])                        # merge overlapping or near-adjacent matched windows
        for a, b in spans[1:]:
            if a <= cur[1] + W:
                cur[1] = max(cur[1], b)
            else:
                runs.append(cur); cur = [a, b]
        runs.append(cur)
        long_runs = [r for r in runs if r[1] - r[0] + 1 >= MIN_SPAN]
        covered = sum(r[1] - r[0] + 1 for r in long_runs)
        if long_runs and covered / total_tokens >= MIN_SHARE:
            out.append({**cp.component(cid), "cid": cid, "share": round(covered / total_tokens, 3), "tokens": covered, "runs": len(long_runs)})
    # the same code in several releases of one package is one result: keep the release it shares the most with
    best: dict[tuple, dict] = {}
    for m in out:
        k = (m.get("ecosystem"), m.get("name"))
        if k not in best or (m["share"], m["tokens"]) > (best[k]["share"], best[k]["tokens"]):
            best[k] = m
    return sorted(best.values(), key=lambda m: -m["share"])


def scan(root: str, max_files: int = 20_000) -> list[dict]:
    """[{file, matches:[component...]}] for every source file in the tree that resembles corpus code."""
    if not corpus.available():
        return []
    cp = corpus.Corpus()
    out, n = [], 0
    try:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP]
            for fn in files:
                if os.path.splitext(fn)[1].lower() not in SOURCE_EXT:
                    continue
                n += 1
                if n > max_files:
                    return out
                p = os.path.join(d, fn)
                try:
                    if os.path.getsize(p) > 1_000_000:
                        continue
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except OSError:
                    continue
                m = match_file(cp, text)
                if m:
                    out.append({"file": os.path.relpath(p, root).replace("\\", "/"), "matches": m})
    finally:
        cp.close()
    return out


def findings(root: str, repo: str, declared: set | None = None, identified_dirs: set | None = None) -> list[dict]:
    """NM-SNP-001: code that resembles a published open-source release, one finding per package with every file listed.

    ``declared`` holds names of packages the project already declares; copied code from one of them is reported at low
    severity. ``identified_dirs`` holds folders already reported as a whole component by file signatures: their files
    are not reported again."""
    from .licence_scan import _kind
    idirs = tuple(d.rstrip("/") + "/" for d in (identified_dirs or ()) if d and d != ".")
    groups: dict[tuple, dict] = {}
    for r in scan(root):
        if idirs and r["file"].startswith(idirs):
            continue
        m = r["matches"][0]
        g = groups.setdefault((m["name"], m["version"]), {"m": m, "files": [], "tokens": 0})
        g["files"].append((r["file"], m["share"]))
        g["tokens"] += m["tokens"]
    out = []
    for (name, version), g in groups.items():
        m, files = g["m"], sorted(g["files"], key=lambda x: -x[1])
        lic = m.get("licence") or "unknown"
        kind = _kind(lic) if lic != "unknown" else "unknown"
        sev = {"strong_copyleft": "high", "network_copyleft": "high", "restrictive": "high", "weak_copyleft": "medium"}.get(kind, "low")
        if declared and name in declared:
            sev = "low"
        out.append({"engine": "license", "rule_id": "NM-SNP-001", "severity": sev, "file": files[0][0], "line": 1, "repo": repo,
                    "title": f"{len(files)} file(s) contain code from {name} {version} ({lic})",
                    "license": lic, "package": name, "version": version, "category": "copied-code",
                    "locations": [{"file": f, "line": 1} for f, _ in files[:20]], "occurrences": len(files),
                    "evidence": f"{g['tokens']} matching tokens; strongest match {round(files[0][1] * 100)}% of {files[0][0]} (identifiers and layout ignored)",
                    "remediation": (f"Parts of these files match {name} {version}, which is under {lic}. If the code was copied, its "
                                    "licence applies to the copy: keep the notice and, for copyleft licences, the terms for the combined "
                                    "work. Depend on the package instead of copying it, rewrite the part, or get approval. A match is "
                                    "similarity, not proof of copying; compare the files.")})
    return out

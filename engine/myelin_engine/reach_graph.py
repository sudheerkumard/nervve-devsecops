# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# not derived from any third-party reachability or SCA product.
"""Entry-point-aware reachability.

Function-level reachability (``reachability.py``) answers "does first-party code call the vulnerable function?". This
module goes one step further and asks "is that call site reachable from an application entry point?" — a web route, a
request handler, ``main`` or a serverless handler — by walking a first-party file import graph from the entry files to
the file that holds the call.

A call that an entry point reaches is exposed; a call reachable only from code no entry point touches (dead code, an
unused helper, a script) is real but lower priority. Entry-point analysis only ever *raises* confidence or lowers
priority — it never marks a finding safe, because dynamic dispatch, reflection and frameworks route to code without a
static edge.
"""
from __future__ import annotations

import os
import re

# A file is an entry point when it registers a route/handler, starts a server or is a program/serverless entry.
ENTRY = {
    "pypi": re.compile(r"""(?mx)
        @\w+\.(?:route|get|post|put|delete|patch|websocket)\b      # Flask/FastAPI/Starlette route decorators
      | \bFastAPI\s*\(                                             # app = FastAPI()
      | \bFlask\s*\(__name__                                       # app = Flask(__name__)
      | ^\s*urlpatterns\s*=                                        # Django URLconf
      | \bdef\s+(?:lambda_)?handler\s*\(                           # AWS Lambda handler
      | if\s+__name__\s*==\s*['"]__main__['"]                      # script entry
      | @(?:app|celery|shared_task)\.task\b                        # task worker entry
    """),
    "npm": re.compile(r"""(?mx)
        \b(?:app|router|server)\.(?:get|post|put|delete|patch|use|all|listen)\s*\(   # express/koa/fastify
      | \bcreateServer\s*\(
      | exports\.handler\s*=|export\s+(?:async\s+)?function\s+handler\b|export\s+const\s+handler\b   # serverless
      | addEventListener\s*\(\s*['"]fetch['"]                     # edge/worker
    """),
    "generic": re.compile(r"""(?mx)
        \bfunc\s+main\s*\(                                         # Go
      | \bhttp\.HandleFunc\s*\(|\.HandleFunc\s*\(|\brouter\.(?:GET|POST|PUT|DELETE)\s*\(   # Go HTTP
      | public\s+static\s+void\s+main\s*\(                        # Java
      | @(?:RestController|Controller|RequestMapping|GetMapping|PostMapping)\b            # Spring
      | \[ApiController\]|\bMapControllers\s*\(                    # ASP.NET
      | \bfn\s+main\s*\(                                           # Rust
    """),
}

SOURCE_EXT = {".py": "pypi", ".js": "npm", ".jsx": "npm", ".mjs": "npm", ".cjs": "npm", ".ts": "npm", ".tsx": "npm"}
MAX_DEPTH = 8


def entry_files(src: dict) -> dict:
    """{eco: set(relative path)} of files that look like an application entry point."""
    out: dict[str, set] = {}
    for eco, files in src.items():
        rx = ENTRY.get(eco) or ENTRY["generic"]
        hits = {rel for rel, text in files if rx.search(text)}
        if hits:
            out[eco] = hits
    return out


def _py_module_index(files):
    """rel path -> dotted module name (best effort), for resolving Python imports to files."""
    idx = {}
    for rel, _ in files:
        mod = re.sub(r"\.py$", "", rel).replace("/", ".")
        mod = re.sub(r"\.__init__$", "", mod)
        idx[rel] = mod
    return idx


def _py_edges(files):
    """file -> set(first-party files it imports), resolved by suffix match on dotted module paths."""
    mods = _py_module_index(files)
    by_mod = {}
    for rel, mod in mods.items():
        by_mod.setdefault(mod, rel)
    names = sorted(by_mod, key=len, reverse=True)
    imp = re.compile(r"(?m)^\s*(?:from\s+([.\w]+)\s+import\b|import\s+([.\w]+))")
    edges = {}
    for rel, text in files:
        tgt = set()
        for m in imp.finditer(text):
            dotted = (m.group(1) or m.group(2) or "").lstrip(".")
            if not dotted:
                continue
            for mod in names:                               # match the longest module whose path this import names
                if dotted == mod or dotted.startswith(mod + ".") or mod.endswith("." + dotted):
                    tgt.add(by_mod[mod])
                    break
        edges[rel] = tgt - {rel}
    return edges


def _js_edges(files):
    """file -> set(first-party files) via relative import/require, resolving .js/.ts/.jsx/.tsx and /index."""
    present = {rel for rel, _ in files}

    def resolve(frm, spec):
        base = os.path.normpath(os.path.join(os.path.dirname(frm), spec)).replace(os.sep, "/")
        cands = [base + e for e in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")] + \
                [base + "/index" + e for e in (".ts", ".tsx", ".js", ".jsx")] + [base]
        return next((c for c in cands if c in present), None)

    rel_imp = re.compile(r"""(?:from\s*|require\s*\(|import\s*\()\s*['"](\.[^'"]+)['"]""")
    edges = {}
    for rel, text in files:
        tgt = set()
        for m in rel_imp.finditer(text):
            r = resolve(rel, m.group(1))
            if r and r != rel:
                tgt.add(r)
        edges[rel] = tgt
    return edges


def _path(edges: dict, entries: set, target: str) -> list | None:
    """Shortest file path from any entry file to ``target`` (BFS, bounded depth)."""
    if target in entries:
        return [target]
    from collections import deque
    q = deque((e, [e]) for e in entries)
    seen = set(entries)
    while q:
        cur, path = q.popleft()
        if len(path) > MAX_DEPTH:
            continue
        for nxt in edges.get(cur, ()):
            if nxt == target:
                return path + [nxt]
            if nxt not in seen:
                seen.add(nxt)
                q.append((nxt, path + [nxt]))
    return None


def enrich(src: dict, findings: list[dict]) -> dict:
    """For SCA findings already marked function-reachable, add whether an entry point reaches the call site, and the
    file path if so. Returns counts {reached, not_reached}."""
    entries = entry_files(src)
    edge_cache: dict[str, dict] = {}

    def edges_for(eco):
        if eco not in edge_cache:
            files = src.get(eco) or []
            edge_cache[eco] = _py_edges(files) if eco == "pypi" else _js_edges(files) if eco == "npm" else {}
        return edge_cache[eco]

    counts = {"reached": 0, "not_reached": 0}
    for f in findings:
        r = f.get("reachability") or {}
        if r.get("level") != "function" or not r.get("calls"):
            continue
        eco = str(f.get("ecosystem") or "").lower()
        ent = entries.get(eco)
        edges = edges_for(eco)
        if not ent or not edges:
            continue
        best = None
        for c in r["calls"]:
            if c.get("test"):
                continue
            p = _path(edges, ent, c["file"])
            if p and (best is None or len(p) < len(best[1])):
                best = (c, p)
        if best:
            c, p = best
            r["entrypoint"] = {"reachable": True, "entry": p[0], "call_site": c["file"], "path": p,
                               "note": f"an entry point reaches {c['symbol']} at {c['file']}:{c['line']} in {len(p)} file(s)"}
            r["confidence"] = "high"
            f["exposure"] = f.get("exposure") or "entrypoint"
            f["evidence"] = (f.get("evidence") or "") + f" · entry-point path: {' → '.join(p)}"
            counts["reached"] += 1
        else:
            r["entrypoint"] = {"reachable": False,
                               "note": "called in first-party code, but no static path from an application entry point "
                                       "was found (may still be reached dynamically)"}
            counts["not_reached"] += 1
    return counts

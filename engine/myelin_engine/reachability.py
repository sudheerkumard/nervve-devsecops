# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Function-level reachability for dependency vulnerabilities.

The import check in the orchestrator answers "does first-party code import the vulnerable package?". This module goes
one level deeper and asks "does first-party code call the vulnerable function?", using the vulnerable symbols an
advisory publishes:

  structured   OSV ``ecosystem_specific`` data: Go ``imports[].symbols``, RustSec ``affects.functions``, and
               ``affected_functions`` / ``vulnerable_functions`` lists where a database provides them
  advisory     function or method names written in the advisory text (``parse()``, "the `merge` function")

Each SCA finding gets a ``reachability`` record:

  level  function             a call to a vulnerable function was found (file, line and code are the evidence)
         function_not_called  the package is imported, the advisory lists its vulnerable functions, none is called
         import               the package is imported; no function-level data, or only advisory-text names, none called
         not_imported         the package is not imported by first-party code
         transitive           a transitive dependency: reachable only through the package that pulls it in
         unknown              the language or the import style could not be analysed

``reachable`` becomes False only for ``function_not_called`` with structured symbols, and for ``not_imported`` when
the import check already proved it; advisory-text names are used to confirm a call, never to rule one out. Dynamic
dispatch, reflection and code generation can call a function without naming it, so ``function_not_called`` lowers the
priority of a finding; it does not close it.
"""
import os
import re

SOURCE_EXT = {
    ".py": "pypi", ".js": "npm", ".jsx": "npm", ".mjs": "npm", ".cjs": "npm", ".ts": "npm", ".tsx": "npm",
    ".java": "maven", ".kt": "maven", ".scala": "maven", ".groovy": "maven", ".go": "go", ".rs": "cargo",
    ".cs": "nuget", ".php": "composer", ".rb": "gem",
}
SKIP = {".git", "node_modules", ".venv", "venv", "vendor", "dist", "build", "target", "bin", "obj", "__pycache__",
        ".next", ".tox", "site-packages"}
TEST = re.compile(r"(^|/)(tests?|spec|__tests__|testdata|fixtures?)(/|$)|(_test|\.test|\.spec)\.\w+$", re.I)
ALIASES = {"pyyaml": "yaml", "scikit-learn": "sklearn", "pillow": "PIL", "beautifulsoup4": "bs4",
           "python-dateutil": "dateutil", "opencv-python": "cv2"}
# words that appear in back-ticks in advisories but are not function names
NOT_FUNCS = {"true", "false", "null", "none", "undefined", "npm", "pip", "yarn", "http", "https", "url", "json", "html",
             "the", "and", "for", "this", "that", "with", "from", "import", "require", "package", "version", "string",
             "object", "array", "function", "method", "class", "module", "index", "main", "default", "config", "options"}
MAX_FILES, MAX_BYTES = 20000, 1_500_000
FILE_EXT = {"pth", "pt", "bin", "pkl", "pickle", "json", "yaml", "yml", "toml", "txt", "py", "js", "ts", "md", "xml", "html",
            "csv", "zip", "tar", "gz", "so", "dll", "exe", "jar", "h5", "onnx", "safetensors", "cfg", "ini", "env", "lock"}


_IMPORT = {
    "pypi": r"(?m)^\s*(?:from\s+{m}(?:\.[\w.]+)?\s+import\b|import\s+{m}\b)",
    "npm": r"""(?:from\s*|import\s*\(|require\s*\()\s*['"]{m}(?:/[^'"]*)?['"]""",
    "maven": r"(?m)^\s*import\s+(?:static\s+)?{m}[.;]",
    "go": r"""['"]{m}(?:/[^'"]*)?['"]""",
    "cargo": r"(?m)(?:^\s*(?:use|extern\s+crate)\s+{m}\b|\b{m}::)",
    "nuget": r"(?m)^\s*using\s+(?:static\s+)?{m}[.;]",
    "composer": r"(?m)^\s*use\s+{m}\\",
    "gem": r"""require\s*\(?\s*['"]{m}['"]""",
}


def _import_rx(eco: str, mod: str) -> re.Pattern | None:
    t = _IMPORT.get(eco)
    return re.compile(t.replace("{m}", re.escape(mod))) if t else None


def module_names(eco: str, name: str) -> list[str]:
    """The names a package is imported by in source code."""
    n = str(name or "")
    if eco == "pypi":
        return [ALIASES.get(n.lower(), n.replace("-", "_")), n.replace("-", "_").lower()]
    if eco == "maven":
        group, _, artifact = n.partition(":")
        return [g for g in (group, f"{group}.{artifact.replace('-', '')}") if g]
    if eco == "cargo":
        return [n.replace("-", "_")]
    if eco == "composer":
        vendor, _, pkg = n.partition("/")
        return [x for x in (vendor.capitalize(), "".join(p.capitalize() for p in re.split(r"[-_]", pkg)) if pkg else "") if x]
    return [n]


def index(path: str) -> dict[str, list[tuple[str, str]]]:
    """First-party source files by ecosystem: [(relative path, text)]. Tests are kept but marked by path."""
    out: dict[str, list[tuple[str, str]]] = {}
    n = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP and not d.startswith(".")]
        for fn in files:
            eco = SOURCE_EXT.get(os.path.splitext(fn)[1].lower())
            if not eco:
                continue
            p = os.path.join(root, fn)
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    continue
                with open(p, encoding="utf-8", errors="ignore") as fh:
                    out.setdefault(eco, []).append((os.path.relpath(p, path).replace(os.sep, "/"), fh.read()))
            except OSError:
                continue
            n += 1
            if n >= MAX_FILES:
                return out
    return out


# --------------------------------------------------------------------------- vulnerable symbols from advisories
_TICK = re.compile(r"`([A-Za-z_$][\w$]*(?:(?:\.|::|#)[A-Za-z_$][\w$]*)*)\s*(\([^`)]*\))?`")
_PHRASE = re.compile(r"(?i)\b(?:the|in|via|through|calling|calls to)\s+`?([A-Za-z_$][\w$.:#]{2,60})`?\s*(?:\(\))?\s+"
                     r"(?:function|method|api|endpoint|helper)\b")


def symbols(doc: dict, eco: str, name: str) -> dict:
    """{"structured": [...], "advisory": [...]} vulnerable function names for one package in an OSV-style record."""
    structured, text = set(), set()
    for a in doc.get("affected") or []:
        pkg = (a.get("package") or {}).get("name") or ""
        if pkg and name and pkg.lower() != str(name).lower() and not pkg.lower().endswith("/" + str(name).lower()):
            continue
        es = a.get("ecosystem_specific") or {}
        for imp in es.get("imports") or []:                       # Go vulnerability database
            structured.update(s for s in imp.get("symbols") or [] if s)
        structured.update(es.get("affected_functions") or [])
        structured.update(es.get("vulnerable_functions") or [])
        structured.update((es.get("affects") or {}).get("functions") or [])  # RustSec
        structured.update((a.get("database_specific") or {}).get("vulnerable_functions") or [])
    blob = f"{doc.get('summary') or ''}\n{doc.get('details') or ''}"
    for m in _TICK.finditer(blob):
        sym, call = m.group(1), m.group(2)
        last = re.split(r"\.|::|#", sym)[-1]
        if call is None and not re.search(r"(?i)" + re.escape(m.group(0)) + r"\s*(function|method)", blob):
            if "." not in sym and "::" not in sym and "#" not in sym:
                continue                                          # bare `word` without () or "function": too vague
        if len(last) >= 3 and last.lower() not in NOT_FUNCS and last.lower() not in FILE_EXT \
                and last.lower() != str(name).lower().split("/")[-1] and not re.fullmatch(r"v?\d[\w.]*", last):
            text.add(sym)
    for m in _PHRASE.finditer(blob):
        sym = m.group(1).rstrip(".")
        last = re.split(r"\.|::|#", sym)[-1]
        if len(last) >= 3 and last.lower() not in NOT_FUNCS:
            text.add(sym)
    return {"structured": sorted(structured)[:40], "advisory": sorted(text - structured)[:20]}


GENERIC = {"load", "loads", "dump", "dumps", "get", "set", "open", "read", "write", "parse", "run", "call", "send", "request",
           "init", "new", "create", "update", "delete", "exec", "eval", "format", "render", "apply", "merge", "extend", "copy",
           "close", "start", "stop", "connect", "decode", "encode", "compile", "execute", "process", "handle", "validate"}


def usable(sym: str, eco: str, name: str, structured: bool) -> str | None:
    """The call pattern to look for, or None when the symbol says nothing about this package's own code.
    Returns "qualified" (match qualifier.function), or "last" (match the function name alone)."""
    parts = re.split(r"\.|::|#", sym)
    last = parts[-1]
    if len(parts) == 1:
        return "last" if (structured or last.lower() not in GENERIC) else None
    q = parts[0]
    mods = {m.split(".")[0].lower() for m in module_names(eco, name)} | {str(name).lower().split("/")[-1].replace("-", "_")}
    if q.lower() in mods:
        return "qualified" if last.lower() in GENERIC or not structured else "last"
    if q[:1].isupper():                                   # Class.method: instances call it as obj.method(...)
        return "last" if last.lower() not in GENERIC else "qualified"
    return "last" if structured else None                 # another module (pickle.load in a transformers advisory)


def _call_rx(sym: str, mode: str = "last") -> re.Pattern:
    parts = re.split(r"\.|::|#", sym)
    last = re.escape(parts[-1])
    if mode == "qualified" and len(parts) > 1:
        q = re.escape(parts[-2])
        return re.compile(rf"(?<![\w$]){q}\s*(?:\.|::|->)\s*{last}\s*(?:<[^>()]*>)?\s*\(")
    return re.compile(rf"(?<![\w$])(?:[\w$]+\s*(?:\.|::|->)\s*)*{last}\s*(?:<[^>()]*>)?\s*\(")


def _decl_rx(sym: str) -> re.Pattern:
    last = re.escape(re.split(r"\.|::|#", sym)[-1])
    return re.compile(rf"(?:\bdef|\bfunction|\bfunc|\bfn|\bpublic|\bprivate|\bprotected|\bstatic)\s+[\w<>\[\], ]*?\b{last}\s*\(")


def _calls(files: list[tuple[str, str]], syms: list[tuple[str, str]]) -> list[dict]:
    hits = []
    for sym, mode in syms:
        rx, decl = _call_rx(sym, mode), _decl_rx(sym)
        for rel, text in files:
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line) and not decl.search(line) and not line.lstrip().startswith(("#", "//", "*", "/*")):
                    hits.append({"symbol": sym, "file": rel, "line": i, "code": line.strip()[:200], "test": bool(TEST.search(rel))})
                    break
            if len(hits) >= 12:
                return hits
    return hits


def assess(src: dict, finding: dict, syms: dict | None, imported: bool | None) -> dict:
    """Reachability record for one SCA finding."""
    eco, name = str(finding.get("ecosystem") or "").lower(), finding.get("package") or ""
    syms = syms or {"structured": [], "advisory": []}
    if finding.get("introduced_by") and finding.get("dependency_type") == "transitive":
        return {"level": "transitive", "via": finding["introduced_by"], "symbols": syms["structured"] or syms["advisory"],
                "note": f"pulled in by {finding['introduced_by']}; reachable only through that package"}
    files = src.get(eco) or []
    if not files:
        return {"level": "unknown", "note": "no first-party source in this language to analyse"}
    users = []
    for mod in module_names(eco, name):
        rx = _import_rx(eco, mod)
        if rx:
            users = [(rel, t) for rel, t in files if rx.search(t)]
            if users:
                break
    if not users:
        if imported is False:
            return {"level": "not_imported", "note": "no first-party file imports this package"}
        return {"level": "unknown", "note": "the import style could not be matched (dynamic import, alias or generated code)"}
    importers = sorted({rel for rel, _ in users})[:10]
    plan = [(x, m) for x in syms["structured"] if (m := usable(x, eco, name, True))] + \
           [(x, m) for x in syms["advisory"] if (m := usable(x, eco, name, False))]
    known = [x for x, _ in plan]
    if not known:
        return {"level": "import", "importers": importers, "note": "imported; the advisory does not name the vulnerable functions"}
    hits = _calls(users, plan)
    prod = [h for h in hits if not h["test"]]
    if prod or hits:
        return {"level": "function", "symbols": known, "calls": (prod or hits)[:6], "importers": importers,
                "source": "advisory data" if any(h["symbol"] in syms["structured"] for h in hits) else "advisory text",
                "note": ("called from production code" if prod else "called only from tests")}
    if syms["structured"]:
        return {"level": "function_not_called", "symbols": syms["structured"], "importers": importers,
                "note": "imported, but none of the vulnerable functions published in the advisory is called"}
    return {"level": "import", "symbols": known, "importers": importers,
            "note": "imported; the functions named in the advisory text were not found as direct calls"}


def apply(path: str, findings: list[dict], src: dict | None = None) -> dict:
    """Annotate SCA findings in place. Returns counts by level."""
    sca = [f for f in findings if f.get("engine") == "sca" and f.get("package")]
    if not sca:
        return {}
    src = index(path) if src is None else src
    counts: dict[str, int] = {}
    for f in sca:
        r = assess(src, f, f.get("vulnerable_functions"), f.get("reachable"))
        f["reachability"] = r
        lvl = r["level"]
        counts[lvl] = counts.get(lvl, 0) + 1
        if lvl == "function":
            f["reachable"] = True if any(not c["test"] for c in r["calls"]) else f.get("reachable")
            first = r["calls"][0]
            f["evidence"] = (f.get("evidence") or "") + f" · calls {first['symbol']} at {first['file']}:{first['line']}"
        elif lvl == "function_not_called":
            f["reachable"] = False
        elif lvl == "not_imported":
            f["reachable"] = False
    try:                                  # entry-point reachability: is a function-reachable call site reached from an entry point?
        from . import reach_graph
        counts["entrypoint"] = reach_graph.enrich(src, sca)
    except Exception:  # noqa: BLE001 - enrichment is best-effort; never fail the scan
        pass
    return counts

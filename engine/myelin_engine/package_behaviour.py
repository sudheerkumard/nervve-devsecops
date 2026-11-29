# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Malicious-package detection that does not wait for an advisory.

Advisory feeds describe a malicious release hours or days after it is published. The releases that cause the damage
are installed in that window, so this module looks at the release itself:

  release age        how long ago the resolved version was published (npm / PyPI registry metadata, online)
  package age        a package created days ago that is already a dependency (the pre-staged dropper pattern)
  behaviour          what the package code does at install time: network calls, remote code execution,
                     obfuscated payloads, credential harvesting, self-deletion after running

Behaviour is read from installed copies inside the scanned tree (node_modules, site-packages, vendored packages) and,
online, from the published archive of releases that are new or run install scripts. The score is a sum of weighted
indicators (0-10); a person decides, and nothing here calls a package malicious unless an advisory does.
"""
import io
import json
import os
import re
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import vulndb

FRESH_HOURS = float(os.environ.get("MYELIN_MIN_RELEASE_AGE_HOURS", "72"))
NEW_PACKAGE_DAYS = float(os.environ.get("MYELIN_NEW_PACKAGE_DAYS", "30"))
MAX_LOOKUPS = int(os.environ.get("MYELIN_RELEASE_LOOKUPS", "400"))
MAX_ARCHIVE = 8 * 1024 * 1024
HOOKS = ("preinstall", "install", "postinstall")
CODE_EXT = (".js", ".cjs", ".mjs", ".ts", ".py", ".sh", ".ps1", ".bat", ".cmd", ".pth")

NOT_SHIPPED = re.compile(r"(^|/)(tests?|__tests__|spec|testing|docs?|examples?|benchmarks?|fixtures?)(/|$)", re.I)
# indicators that are normal for a library at run time; they count only for code that runs at install time
RUNTIME_NORMAL = {"network call", "reads every environment variable", "per-platform payload"}
# (name, weight, pattern). Weights are summed per package and capped at 10.
INDICATORS = [
    ("network call", 2, re.compile(r"\b(https?\.(get|request)|fetch\s*\(|net\.connect|dns\.(resolve|lookup)|XMLHttpRequest|"
                                   r"axios\.(get|post)|urllib\.request|requests\.(get|post)|http\.client|socket\.socket)")),
    ("runs a shell or downloads code", 2, re.compile(r"(child_process|execSync|spawnSync|exec\s*\(|spawn\s*\(|os\.system|subprocess\.)"
                                                     r"[\s\S]{0,200}?\b(curl|wget|powershell|bash\s+-c|sh\s+-c|Invoke-WebRequest|certutil|bitsadmin)")),
    ("obfuscated code", 3, re.compile(r"(_0x[0-9a-f]{4,}[\s\S]{0,400}?){10}|(eval|Function)\s*\(\s*(atob|Buffer\.from)\s*\(|"
                                      r"exec\s*\(\s*(base64\.b64decode|zlib\.decompress|marshal\.loads)|"
                                      r"String\.fromCharCode\s*\(\s*(\d+\s*,\s*){40}")),
    ("large encoded payload", 2, re.compile(r"['\"][A-Za-z0-9+/]{800,}={0,2}['\"]")),
    ("reads every environment variable", 2, re.compile(r"JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(keys|entries)\s*\(\s*process\.env\s*\)|"
                                                       r"dict\s*\(\s*os\.environ\s*\)|os\.environ\.items\s*\(")),
    ("reads tokens or credentials", 2, re.compile(r"(NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AZURE_CLIENT_SECRET|"
                                                  r"\.npmrc|\.ssh/id_|\.aws/credentials|\.docker/config\.json|\.kube/config|"
                                                  r"Login Data|wallet\.dat|Local Storage/leveldb)")),
    ("deletes or replaces itself after running", 3, re.compile(r"(unlinkSync|unlink|rmSync|os\.remove)\s*\(\s*(__filename|__file__|['\"][^'\"]*package\.json)|"
                                                              r"renameSync\s*\([^)]*package\.(md|bak|json)")),
    ("per-platform payload", 2, re.compile(r"process\.platform\s*===?\s*['\"](win32|darwin|linux)['\"][\s\S]{0,400}?"
                                           r"(chmod|execFile|spawn|writeFileSync)|platform\.system\(\)[\s\S]{0,300}?(chmod|subprocess)")),
    ("contacts a paste, webhook or tunnel host", 2, re.compile(r"(?i)(webhook\.site|pastebin\.com|transfer\.sh|ngrok\.(io|app)|"
                                                              r"discord(app)?\.com/api/webhooks|t\.me/|api\.telegram\.org|"
                                                              r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}\b)")),
    ("persistence or startup change", 2, re.compile(r"(?i)(crontab|LaunchAgents|\\\\CurrentVersion\\\\Run|schtasks|systemctl\s+enable|\.bashrc|\.zshrc)")),
]


def _now():
    return datetime.now(timezone.utc)


def _age_hours(iso: str | None) -> float | None:
    try:
        return (_now() - datetime.fromisoformat(str(iso).replace("Z", "+00:00"))).total_seconds() / 3600
    except (TypeError, ValueError):
        return None


def score(files: dict[str, str], hooks: dict[str, str] | None = None) -> dict:
    """Behaviour score of one package. ``files`` maps a path inside the package to its text; ``hooks`` are its
    install-time lifecycle scripts (npm) or None."""
    hooks = hooks or {}
    hits, total = [], 0
    # the files run at install time, when the hooks name them; otherwise every code file
    files = {p: t for p, t in files.items() if not NOT_SHIPPED.search(p)}
    named = {m for cmd in hooks.values() for m in re.findall(r"[\w./-]+\.(?:c?js|mjs|py|sh)", cmd)}
    install_files = {p: t for p, t in files.items() if (named and any(p.endswith(n.lstrip("./")) for n in named))
                     or p.endswith(("setup.py", ".pth"))}
    install = bool(hooks) or bool(install_files)
    scope = install_files or files
    blob = "\n".join(list(hooks.values()) + [t[:400_000] for t in scope.values()])
    for name, w, rx in INDICATORS:
        if name in RUNTIME_NORMAL and not install:
            continue
        m = rx.search(blob)
        if m:
            total += w
            where = next((p for p, t in scope.items() if rx.search(t[:400_000])), "install script")
            hits.append({"indicator": name, "weight": w, "where": where, "sample": re.sub(r"\s+", " ", m.group(0))[:120]})
    if install and hits:
        total += 1
        hits.insert(0, {"indicator": "runs at install time", "weight": 1, "where": ", ".join(f"{k}: {v}" for k, v in hooks.items())[:160] or "setup.py"})
    return {"score": min(10, total), "indicators": hits, "install_time": install}


# --------------------------------------------------------------------------- installed copies in the scanned tree
def installed(root: str, limit: int = 3000) -> list[dict]:
    """Packages present in node_modules / site-packages under root: [{ecosystem, name, version, files, hooks, path}]."""
    out = []
    for base, dirs, files in os.walk(root):
        rel = os.path.relpath(base, root).replace(os.sep, "/")
        if rel.count("/") > 8 or "/.git" in f"/{rel}":
            dirs[:] = []
            continue
        if "package.json" in files and "/node_modules/" in f"/{rel}/":
            try:
                meta = json.load(open(os.path.join(base, "package.json"), encoding="utf-8", errors="ignore"))
            except (OSError, ValueError):
                meta = None
            if isinstance(meta, dict) and meta.get("name"):
                hooks = {h: str(c) for h, c in (meta.get("scripts") or {}).items() if h in HOOKS}
                if hooks or meta.get("bin"):
                    out.append({"ecosystem": "npm", "name": meta["name"], "version": str(meta.get("version") or ""),
                                "hooks": hooks, "path": rel, "files": _read_tree(base)})
                dirs[:] = [d for d in dirs if d == "node_modules"]
        elif rel.endswith(("site-packages", "dist-packages")):
            for fn in files:
                if fn.endswith(".pth"):
                    try:
                        text = open(os.path.join(base, fn), encoding="utf-8", errors="ignore").read(200_000)
                    except OSError:
                        continue
                    if re.search(r"(?m)^\s*import\s", text):           # .pth lines starting with import run at every start-up
                        out.append({"ecosystem": "pypi", "name": fn[:-4], "version": "", "hooks": {}, "path": f"{rel}/{fn}",
                                    "files": {fn: text}})
            dirs[:] = []
        if len(out) >= limit:
            break
    return out


def _read_tree(base: str, max_files: int = 60) -> dict[str, str]:
    files = {}
    for b, ds, fs in os.walk(base):
        ds[:] = [d for d in ds if d not in ("node_modules", "test", "tests", "__tests__", "docs", "examples")]
        for fn in fs:
            if fn.endswith(CODE_EXT) and len(files) < max_files:
                p = os.path.join(b, fn)
                try:
                    if os.path.getsize(p) < 3_000_000:
                        files[os.path.relpath(p, base).replace(os.sep, "/")] = open(p, encoding="utf-8", errors="ignore").read()
                except OSError:
                    pass
    return files


# --------------------------------------------------------------------------- registry metadata (online)
def _npm(name: str, version: str) -> dict | None:
    enc = name.replace("/", "%2F")
    abbrev = vulndb._http_json(f"{vulndb.NPM_URL}/{enc}", ttl=3600, headers={"Accept": "application/vnd.npm.install-v1+json"})
    if not isinstance(abbrev, dict):
        return None
    ver = (abbrev.get("versions") or {}).get(version) or {}
    out = {"has_install_script": bool(ver.get("hasInstallScript")), "tarball": (ver.get("dist") or {}).get("tarball"),
           "versions": len(abbrev.get("versions") or {}), "release_age_h": None, "package_age_d": None}
    mod_age = _age_hours(abbrev.get("modified"))
    if mod_age is not None and mod_age > FRESH_HOURS and out["versions"] > 3:
        return out                                     # nothing published inside the window and not a brand-new package
    full = vulndb._http_json(f"{vulndb.NPM_URL}/{enc}", ttl=3600)
    t = (full or {}).get("time") or {}
    out["release_age_h"] = _age_hours(t.get(version))
    created = _age_hours(t.get("created"))
    out["package_age_d"] = None if created is None else created / 24
    return out


def _pypi(name: str, version: str) -> dict | None:
    doc = vulndb._http_json(f"{vulndb.PYPI_URL}/pypi/{name}/{version}/json", ttl=3600)
    if not isinstance(doc, dict):
        return None
    urls = doc.get("urls") or []
    up = min((u.get("upload_time_iso_8601") for u in urls if u.get("upload_time_iso_8601")), default=None)
    sdist = next((u.get("url") for u in urls if u.get("packagetype") == "sdist"), None)
    out = {"has_install_script": bool(sdist and not any(u.get("packagetype") == "bdist_wheel" for u in urls)),
           "tarball": sdist, "release_age_h": _age_hours(up), "package_age_d": None, "versions": None}
    if out["release_age_h"] is not None and out["release_age_h"] <= FRESH_HOURS:
        proj = vulndb._http_json(f"{vulndb.PYPI_URL}/pypi/{name}/json", ttl=3600) or {}
        rel = proj.get("releases") or {}
        first = min((f.get("upload_time_iso_8601") for files in rel.values() for f in files or [] if f.get("upload_time_iso_8601")), default=None)
        out["versions"] = len(rel)
        age = _age_hours(first)
        out["package_age_d"] = None if age is None else age / 24
    return out


def release_info(comps: list[dict]) -> dict[tuple, dict]:
    """{(ecosystem, name, version): registry facts} for npm and PyPI components (online only; empty offline)."""
    if vulndb.offline():
        return {}
    todo = [(c["ecosystem"], c["name"], str(c.get("version") or "")) for c in comps
            if c.get("ecosystem") in ("npm", "pypi") and c.get("version") and not c.get("detection")]
    todo = list(dict.fromkeys(todo))[:MAX_LOOKUPS]

    def one(k):
        try:
            return k, (_npm if k[0] == "npm" else _pypi)(k[1], k[2])
        except Exception:  # noqa: BLE001 - registry unreachable: no claim either way
            return k, None
    with ThreadPoolExecutor(max_workers=8) as ex:
        return {k: v for k, v in ex.map(one, todo) if v}


def fetch_archive(url: str) -> dict[str, str]:
    """Code files from a published npm tarball or PyPI sdist (online, size-capped, never executed or extracted to disk)."""
    data = vulndb._http_bytes(url, limit=MAX_ARCHIVE)
    if not data:
        return {}
    files = {}
    try:
        if url.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for n in z.namelist()[:400]:
                    if n.endswith(CODE_EXT + ("package.json",)) and z.getinfo(n).file_size < 3_000_000:
                        files[n.split("/", 1)[-1]] = z.read(n).decode("utf-8", "ignore")
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
                for m in t.getmembers()[:400]:
                    if m.isfile() and m.size < 3_000_000 and m.name.endswith(CODE_EXT + ("package.json",)):
                        fh = t.extractfile(m)
                        if fh:
                            files[m.name.split("/", 1)[-1]] = fh.read().decode("utf-8", "ignore")
    except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError):
        return {}
    return files

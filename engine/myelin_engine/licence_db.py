# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Offline licence database: the declared licence of the most-used packages of each ecosystem.

Many manifests carry no licence (a .csproj PackageReference, a go.mod line, a Gradle coordinate), so an offline scan
cannot know it from the repository alone. The advisory pack therefore also ships licences.json.gz, built while the image
is built (scripts/build_licence_pack.py) from public package metadata; a copy ships with the engine itself
(data/licences.json.gz, refreshed weekly by the licence-data workflow), so no network is needed for it at all:

    {"format": 1, "generated_at": "...", "source": "...", "ecosystems": {"nuget": {"newtonsoft.json": "MIT", ...}, ...}}

The entry is the licence of the package's latest release. A licence declared in the SBOM or the manifest, or found
online in the package registry for the exact version, always takes precedence.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import threading

FILE = "licences.json.gz"
_LOCK = threading.Lock()
_CACHE: dict = {"path": None, "mtime": None, "data": None}


BUNDLED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", FILE)


def path() -> str | None:
    """MYELIN_LICENCE_DB, else a refreshed copy in the advisory pack, else the database shipped with the engine."""
    p = os.environ.get("MYELIN_LICENCE_DB")
    if p:
        return p if os.path.isfile(p) else None
    try:
        from . import vulndb
        d = vulndb.export_dir() or vulndb.BUNDLED_EXPORT
        p = os.path.join(d, FILE) if d else None
        if p and os.path.isfile(p):
            return p
    except ImportError:                                  # loaded on its own by the pack builder
        pass
    return BUNDLED if os.path.isfile(BUNDLED) else None


def key(ecosystem: str, name: str) -> str:
    """Name as stored in the database: registries that compare case-insensitively are lower-cased."""
    eco, n = (ecosystem or "").lower(), (name or "").strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", n).lower()
    if eco in ("nuget", "cargo", "crates.io", "composer", "packagist", "rubygems", "gem", "hex", "pub"):
        return n.lower()
    return n


ECOSYSTEM_ALIASES = {"crates.io": "cargo", "gem": "rubygems", "packagist": "composer", "golang": "go"}


def _load() -> dict:
    p = path()
    if not p:
        return {}
    mtime = os.path.getmtime(p)
    with _LOCK:
        if _CACHE["path"] == p and _CACHE["mtime"] == mtime:
            return _CACHE["data"]
        try:
            with gzip.open(p, "rt", encoding="utf-8") as fh:
                doc = json.load(fh)
            data = doc.get("ecosystems") if isinstance(doc, dict) else None
            data = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            data = {}
        _CACHE.update(path=p, mtime=mtime, data=data, meta={k: v for k, v in (doc if isinstance(doc, dict) else {}).items()
                                                               if k != "ecosystems"} if data else {})
        return data


def available() -> bool:
    return bool(_load())


def info() -> dict:
    data = _load()
    return {"path": path(), "ecosystems": {k: len(v) for k, v in data.items()}, **(_CACHE.get("meta") or {})}


def lookup(ecosystem: str, name: str) -> str | None:
    data = _load()
    if not data:
        return None
    eco = ECOSYSTEM_ALIASES.get((ecosystem or "").lower(), (ecosystem or "").lower())
    table = data.get(eco)
    if not table:
        return None
    v = table.get(key(eco, name))
    return v if isinstance(v, str) and v else None


def fill(components: list[dict]) -> int:
    """Set the licence of components that have none from the database. Returns how many were filled."""
    if not available():
        return 0
    n = 0
    for c in components:
        if str(c.get("license") or "unknown").lower() not in ("unknown", "", "none", "noassertion"):
            continue
        lic = lookup(c.get("ecosystem"), c.get("name"))
        if lic:
            c["license"], c["license_source"] = lic, "offline licence database (latest release)"
            n += 1
    if n:
        from . import vulndb
        vulndb.scan_status()["sources"].add("offline licence database")
    return n

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Learned component identities: what the product has seen in earlier scans, kept on this machine.

Every scan teaches it which ecosystem a package name belongs to (``paho-mqtt`` was always ``pypi``). When a later SBOM
lists the same name with no package URL, the component is identified from what was learned, scanned like any other, and
marked in the report as identified by learning, so a reader can weigh it. A person can also map a name by hand.

What it does not do: it never changes rules, code or policy by itself, it never guesses a name that has been seen in two
different ecosystems, and it stores only package names and the ecosystem, never paths, repository names or findings.
Set ``MYELIN_LEARNING=0`` to switch it off. The file is plain JSON and can be read, edited or deleted.
"""
import json
import os
import tempfile
import threading
from datetime import datetime, timezone

MAX_NAMES = 20000
MIN_SIGHTINGS = 2                       # one sighting is not enough to name a package in someone else's SBOM
_LOCK = threading.Lock()
_ECO_TO_PURL = {"go": "golang"}


def enabled() -> bool:
    return os.environ.get("MYELIN_LEARNING", "1").lower() not in ("0", "false", "no", "off")


def path() -> str:
    explicit = os.environ.get("MYELIN_LEARNED_FILE")
    if explicit:
        return explicit
    from . import vulndb
    return os.path.join(vulndb._cache_dir(), "learned.json")


def _load() -> dict:
    try:
        with open(path(), encoding="utf-8") as fh:
            d = json.load(fh)
        if isinstance(d, dict) and d.get("version") == 1:
            return d
    except (OSError, ValueError):
        pass
    return {"version": 1, "identities": {}, "mapped": {}, "first_party": []}


def _save(d: dict) -> None:
    p = path()
    try:
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p) or ".", prefix=".learned-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=1, sort_keys=True)
        os.replace(tmp, p)
    except OSError:
        pass                              # learning is best effort; a read-only home must not stop a scan


def learn(components: list[dict]) -> int:
    """Record the ecosystem of every identified component. Returns how many new names were learned."""
    if not enabled():
        return 0
    with _LOCK:
        d = _load()
        ids, new = d["identities"], 0
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        for c in components:
            name, eco = str(c.get("name") or "").strip().lower(), c.get("ecosystem")
            if not name or not eco or eco in ("os", "cpe", "container") or c.get("identified_by"):
                continue
            e = ids.get(name)
            if e is None:
                if len(ids) >= MAX_NAMES:
                    continue
                e = ids[name] = {"eco": {}, "last": today}
                new += 1
            e["eco"][eco] = e["eco"].get(eco, 0) + 1
            e["last"] = today
        _save(d)
        return new


def identify(name: str) -> tuple[str, str] | None:
    """(ecosystem, how) for a name with no package URL, or None. A manual mapping wins; otherwise the name must have been
    seen at least twice, all in one ecosystem."""
    if not enabled() or not name:
        return None
    d = _load()
    key = str(name).strip().lower()
    mapped = d["mapped"].get(key)
    if mapped:
        return mapped, f"mapped by a person to {mapped}"
    e = d["identities"].get(key)
    if e and len(e["eco"]) == 1:
        eco, n = next(iter(e["eco"].items()))
        if n >= MIN_SIGHTINGS:
            return eco, f"seen {n} times as {eco} in earlier scans"
    return None


def map_name(name: str, ecosystem: str) -> None:
    with _LOCK:
        d = _load()
        d["mapped"][str(name).strip().lower()] = ecosystem
        _save(d)


def is_first_party(name: str) -> bool:
    return str(name or "").strip().lower() in {x.lower() for x in _load().get("first_party", [])}


def mark_first_party(name: str) -> None:
    with _LOCK:
        d = _load()
        if name not in d["first_party"]:
            d["first_party"].append(name)
        _save(d)


def stats() -> dict:
    d = _load()
    return {"enabled": enabled(), "file": path(), "names_learned": len(d["identities"]), "manual_mappings": len(d["mapped"]),
            "first_party_names": len(d["first_party"])}


def purl_type(eco: str) -> str:
    return _ECO_TO_PURL.get(eco, eco)

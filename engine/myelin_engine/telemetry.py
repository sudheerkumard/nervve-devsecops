# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Opt-in usage statistics. Off unless a person turns it on.

What is sent, in full, after a scan (``myelin telemetry show`` prints the exact next payload):
  a random install id, the product version and edition, the operating system family, the Python version, the engine names that ran, the time the scan took in seconds, and counts
  (components, findings by severity), all rounded.
What is never sent: source code, file or folder names, repository names, user names, host names, finding text, secrets,
package names, or anything from the scanned project. The receiver does not store IP addresses.

It is off by default, never runs in offline mode, honours DO_NOT_TRACK=1, and a send never stops or slows a
scan (3 second limit, in the background). A failed send is retried at the next scan; at most 100 events are kept. ``myelin telemetry disable`` deletes the install id.
"""
import json
import os
import platform
import threading
import urllib.request
import uuid
from datetime import datetime, timezone

from . import __version__

# Where statistics go. Empty means nothing leaves the machine: events are only written to the local outbox so that
# ``myelin telemetry show`` has something to show. The project owner sets this to the address of their receiver.
DEFAULT_URL = "https://stats.devsec.ratfleacyber.com/collect.php"
OUTBOX_MAX = 100
TIMEOUT = 3


def _dir() -> str:
    from . import vulndb
    return vulndb._cache_dir()


def _consent_path() -> str:
    return os.environ.get("MYELIN_TELEMETRY_FILE") or os.path.join(_dir(), "telemetry.json")


def _outbox_path() -> str:
    return os.path.join(os.path.dirname(_consent_path()), "telemetry-outbox.jsonl")


def url() -> str:
    return (os.environ.get("MYELIN_TELEMETRY_URL") or DEFAULT_URL).strip()


def _consent() -> dict | None:
    try:
        with open(_consent_path(), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) and d.get("install_id") else None
    except (OSError, ValueError):
        return None


def enabled() -> bool:
    from . import vulndb
    if os.environ.get("DO_NOT_TRACK", "").lower() in ("1", "true", "yes") or vulndb.offline():
        return False
    if os.environ.get("MYELIN_TELEMETRY", "").lower() in ("0", "false", "no", "off"):
        return False
    return _consent() is not None or os.environ.get("MYELIN_TELEMETRY", "").lower() in ("1", "true", "yes")


def enable() -> dict:
    d = _consent() or {"install_id": str(uuid.uuid4()), "consented_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    os.makedirs(os.path.dirname(_consent_path()), exist_ok=True)
    with open(_consent_path(), "w", encoding="utf-8") as fh:
        json.dump(d, fh)
    return d


def disable() -> None:
    for p in (_consent_path(), _outbox_path()):
        try:
            os.remove(p)
        except OSError:
            pass


def _round(n: int) -> int:
    """Counts are rounded so a payload cannot identify a particular project."""
    if n <= 10:
        return int(n)
    step = 10 if n < 100 else 100 if n < 1000 else 1000
    return int(round(n / step) * step)


def payload(result: dict, edition: str = "community") -> dict:
    c = _consent() or {"install_id": str(uuid.uuid4())}
    sev = {}
    for f in result.get("findings") or []:
        if f.get("engine") != "meta":
            sev[f.get("severity") or "medium"] = sev.get(f.get("severity") or "medium", 0) + 1
    return {"schema": 1, "event": "scan", "install_id": c["install_id"], "version": __version__, "edition": edition,
            "os": platform.system(), "python": platform.python_version(),
            "engines": sorted(result.get("engines") or [])[:30] if isinstance(result.get("engines"), (list, tuple)) else [],
            "duration_s": int(result.get("duration_s") or 0),
            "components": _round(int(result.get("components") or 0)),
            "findings": {k: _round(v) for k, v in sorted(sev.items())},
            "day": datetime.now(timezone.utc).strftime("%Y-%m-%d")}


def _append(p: dict) -> None:
    path = _outbox_path()
    try:
        lines = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()[-(OUTBOX_MAX - 1):]
        lines.append(json.dumps(p, sort_keys=True))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        pass


def _flush() -> None:
    target = url()
    if not target.startswith("https://"):
        return                                           # nothing configured, or not encrypted: keep events local
    path = _outbox_path()
    try:
        with open(path, encoding="utf-8") as fh:
            pending = [json.loads(x) for x in fh.read().splitlines() if x.strip()]
    except (OSError, ValueError):
        return
    sent = 0
    for p in pending:
        try:
            req = urllib.request.Request(target, json.dumps(p).encode(), {"Content-Type": "application/json",
                                                                         "User-Agent": f"myelin/{__version__}"})
            urllib.request.urlopen(req, timeout=TIMEOUT).read(0)  # noqa: S310 - https only, checked above
            sent += 1
        except Exception:  # noqa: BLE001 - statistics must never affect a scan
            break
    kept = pending[sent:]
    try:
        if kept:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(json.dumps(x, sort_keys=True) for x in kept) + "\n")
        else:
            os.remove(path)
    except OSError:
        pass


def record_scan(result: dict, edition: str = "community") -> None:
    """Called after a scan. Does nothing unless the person opted in."""
    try:
        if not enabled():
            return
        _append(payload(result, edition))
        threading.Thread(target=_flush, daemon=True, name="myelin-telemetry").start()
    except Exception:  # noqa: BLE001
        pass


def status() -> dict:
    c = _consent()
    return {"enabled": enabled(), "install_id": (c or {}).get("install_id"), "endpoint": url() or "(none set: events stay on this machine)",
            "outbox": _outbox_path(), "env_overrides": {"DO_NOT_TRACK": os.environ.get("DO_NOT_TRACK"),
                                                         "MYELIN_TELEMETRY": os.environ.get("MYELIN_TELEMETRY")}}

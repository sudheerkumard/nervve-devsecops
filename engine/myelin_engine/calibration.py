# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Rule reliability: how often a rule has been right, as a probability with honest uncertainty.

A fixed starting confidence per engine cannot tell a rule that is nearly always right (weak hashing) from one that is
mostly wrong on real code (a pattern for ``exec``). This module keeps, for each rule, how many of its findings were
true and how many were false in labelled data, and turns the counts into a starting confidence:

    p = (n0 * p_engine + true) / (n0 + true + false)

This is the mean of a Beta posterior: the engine's prior (``p_engine``) counts as ``n0`` pseudo-observations, so a rule
seen twice stays close to its engine's prior while a rule seen hundreds of times moves to what the data say. Nothing
is decided from a handful of cases, and the confidence can never reach 0 or 1 (it is bounded to FLOOR..CEIL), so a
rule that is wrong on a benchmark can never hide a finding by itself: the finding stays visible with a low verdict.

Two sources of counts are added together:

  * ``data/rule_precision.json`` ships with the product: counts measured on labelled benchmark code
    (``scripts/benchmark/fit_rule_precision.py`` rebuilds it and states how it was made and what half was held out).
  * a local feedback file (``MYELIN_RULE_FEEDBACK``, default none): counts from this organisation's own decisions,
    ``{"rule-id": [true, false]}``. ``record()`` adds one decision. The organisation's own counts weigh ``LOCAL_WEIGHT``
    times a benchmark count, because code like theirs is better evidence than a lab set.

Set ``MYELIN_CALIBRATION=0`` to use the fixed engine priors only.
"""
import json
import os
import tempfile
import threading

N0 = 6.0                        # pseudo-observations behind the engine prior
FLOOR, CEIL = 0.08, 0.95        # a rule's reliability is never taken to be certain either way
MIN_SEEN = 5                    # fewer labelled findings than this: use the engine prior unchanged
LOCAL_WEIGHT = 3.0
_LOCK = threading.Lock()
_CACHE = {"shipped": None}


def _shipped() -> dict:
    if _CACHE["shipped"] is None:
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "rule_precision.json")
        try:
            _CACHE["shipped"] = json.load(open(p, encoding="utf-8")).get("rules", {})
        except (OSError, ValueError):
            _CACHE["shipped"] = {}
    return _CACHE["shipped"]


_LOCAL = {"path": None, "mtime": None, "data": {}}


def _local() -> dict:
    p = os.environ.get("MYELIN_RULE_FEEDBACK")
    if not p:
        return {}
    try:
        m = os.stat(p).st_mtime_ns
        if _LOCAL["path"] == p and _LOCAL["mtime"] == m:
            return _LOCAL["data"]
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
        _LOCAL.update(path=p, mtime=m, data=data if isinstance(data, dict) else {})
        return _LOCAL["data"]
    except (OSError, ValueError):
        return {}


def counts(rule_id: str) -> tuple[float, float]:
    """(true, false) weighted counts for a rule from both sources."""
    t = f = 0.0
    s = _shipped().get(rule_id)
    if s:
        t += float(s[0]); f += float(s[1])
    loc = _local().get(rule_id)
    if loc:
        t += LOCAL_WEIGHT * float(loc[0]); f += LOCAL_WEIGHT * float(loc[1])
    return t, f


def prior(rule_id: str, engine_prior: float) -> tuple[float, dict | None]:
    """The starting confidence for a rule and, when the data moved it, the evidence behind the number."""
    if os.environ.get("MYELIN_CALIBRATION") == "0" or not rule_id:
        return engine_prior, None
    t, f = counts(rule_id)
    if t + f < MIN_SEEN:
        return engine_prior, None
    p = (N0 * engine_prior + t) / (N0 + t + f)
    p = min(CEIL, max(FLOOR, p))
    return p, {"rule": rule_id, "true": round(t, 1), "false": round(f, 1), "engine_prior": engine_prior, "rule_reliability": round(p, 2)}


def record(rule_id: str, true_positive: bool, path: str | None = None) -> None:
    """Add one decision made by a person about a finding of this rule to the local feedback file."""
    path = path or os.environ.get("MYELIN_RULE_FEEDBACK")
    if not path or not rule_id:
        return
    with _LOCK:
        try:
            data = json.load(open(path, encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        row = data.setdefault(rule_id, [0, 0])
        row[0 if true_positive else 1] += 1
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)) or ".", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)

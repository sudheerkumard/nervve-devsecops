# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Recognising a licence by how much of the standard wording a file shares, not by a few key phrases.

Both texts are normalised (lower case, copyright lines and punctuation removed) and cut into overlapping three-word
shingles. Two numbers decide the match:

  dice      2|D ∩ R| / (|D| + |R|)    how alike the two texts are overall (1 = identical wording)
  coverage  |D ∩ R| / |R|             how much of the standard text the file contains
  purity    |D ∩ R| / |D|             how much of the file is the standard text

  exact      dice >= 0.97                                the standard text
  modified   coverage and purity >= 0.90                 the standard text with edits (a person changed the terms)
  plus_terms coverage >= 0.95, purity < 0.90             the standard text with extra wording (an exception, a
                                                         Commons-Clause-style restriction, a second licence)

A modified or extended licence is not the licence it looks like, which is the case phrase matching cannot see.
The reference texts are in ``data/licence_texts.json.gz`` (``scripts/build_licence_texts.py``).
"""
from __future__ import annotations

import gzip
import json
import os
import re
from collections import Counter

K = 3
EXACT, CLOSE, COVERED = 0.97, 0.90, 0.95
_REF: dict | None = None
_REF_TEXT: dict = {}
_COPYRIGHT = re.compile(r"(?im)^\s*(?:[#*/;-]+\s*)?(?:copyright|\(c\)|©)\b.*$")
_WORD = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return _WORD.findall(_COPYRIGHT.sub(" ", text[:200_000]).lower())


def shingles(text: str) -> set[tuple]:
    t = _tokens(text)
    return {tuple(t[i:i + K]) for i in range(len(t) - K + 1)}


def _refs() -> dict:
    global _REF
    if _REF is None:
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "licence_texts.json.gz")
        try:
            with gzip.open(p, "rt", encoding="utf-8") as fh:
                raw = json.load(fh)
            _REF_TEXT.update(raw)
            _REF = {k: shingles(v) for k, v in raw.items()}
        except (OSError, ValueError):
            _REF = {}
    return _REF


# Words that, when a file uses them more often than the standard text does, usually mean a restriction was added.
RESTRICTING = {"not", "non", "noncommercial", "commercial", "prohibited", "forbidden", "except", "only", "never", "compete",
               "competing", "military", "evil", "hosting", "resale", "paid", "revoked", "terminate", "terminated"}


def _restricting_additions(text: str, spdx: str) -> list[str]:
    ref = _REF_TEXT.get(spdx)
    if ref is None:
        return []
    have, base = Counter(_tokens(text)), Counter(_tokens(ref))
    return sorted(w for w in RESTRICTING if have[w] > base[w])


def best(text: str) -> dict | None:
    """The closest reference licence, or None when nothing is close. ``status`` is exact, modified or plus_terms."""
    d = shingles(text)
    if len(d) < 12:
        return None
    top = None
    for spdx, r in _refs().items():
        inter = len(d & r)
        if not inter:
            continue
        dice, cov, pur = 2 * inter / (len(d) + len(r)), inter / len(r), inter / len(d)
        if top is None or dice > top["dice"]:
            top = {"spdx": spdx, "dice": round(dice, 3), "coverage": round(cov, 3), "purity": round(pur, 3)}
    if not top:
        return None
    extra = _restricting_additions(text, top["spdx"]) if top["dice"] >= EXACT else []
    if extra:
        top["status"], top["restricting_words"] = "modified", extra        # a near-exact copy with a restriction added
    elif top["dice"] >= EXACT:
        top["status"] = "exact"
    elif top["coverage"] >= CLOSE and top["purity"] >= CLOSE:
        top["status"] = "modified"
    elif top["coverage"] >= COVERED:
        top["status"] = "plus_terms"
    else:
        return None
    if top["status"] != "exact":
        top.setdefault("restricting_words", _restricting_additions(text, top["spdx"]))
    return top


def added_wording(text: str, spdx: str, limit: int = 3) -> list[str]:
    """Sentences of the file that the standard text does not contain (what was added or changed)."""
    ref = _refs().get(spdx) or set()
    out = []
    for s in re.split(r"(?<=[.;:])\s+|\n{2,}", text[:200_000]):
        sh = shingles(s)
        if len(sh) >= 6 and len(sh & ref) / len(sh) < 0.5 and not _COPYRIGHT.match(s):
            out.append(re.sub(r"\s+", " ", s).strip()[:240])
        if len(out) >= limit:
            break
    return out

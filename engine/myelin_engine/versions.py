# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Version ordering for each package ecosystem.

Advisory ranges are only as good as the comparison behind them: a pre-release must sort below its release, a Maven
`1.0-rc1` below `1.0`, a NuGet `1.0.0.0` equal to `1.0.0`, a Composer `1.0.0-patch1` above `1.0.0`. `compare(eco, a, b)`
returns -1, 0 or 1, or None when either side cannot be read, so a caller can refuse to guess."""
from __future__ import annotations

import re

_NUM = re.compile(r"\d+")


def _semver_key(v: str):
    v = v.strip()
    v = re.sub(r"^[=v]+\s*", "", v)
    v = v.split("+", 1)[0]
    m = re.fullmatch(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?", v)
    if not m:
        return None
    core = tuple(int(x or 0) for x in m.groups()[:3])
    pre = m.group(4)
    if pre is None:
        return core, (1,)
    return core, (0,) + tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split("."))


# ---- Maven: ComparableVersion qualifier order
_MVN_ORDER = {"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4, "snapshot": 5, "": 6, "ga": 6, "final": 6,
              "release": 6, "sp": 7}


def _maven_key(v: str):
    v = v.strip().lower()
    if not v or not re.match(r"\d", v):
        return None
    tokens = re.findall(r"\d+|[a-z]+", re.sub(r"[-_+]", ".", v))
    # split letter/digit boundaries like rc1 -> rc, 1; drop trailing zeros and release markers
    items = []
    for t in tokens:
        if t.isdigit():
            items.append((2, int(t)))
        else:
            while items and items[-1] == (2, 0):          # 1.0-rc1 is 1-rc1: zeros before a qualifier carry no weight
                items.pop()
            items.append((1, _MVN_ORDER.get(t, 8), t))
    while items and (items[-1] == (2, 0) or (items[-1][0] == 1 and items[-1][1] == 6)):
        items.pop()
    # a qualifier ranks below the missing component, so pad with the release marker
    return tuple(items) + ((1, 6, ""),)


def _nuget_key(v: str):
    v = v.strip().lower().split("+", 1)[0]
    m = re.fullmatch(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9a-z.-]+))?", v)
    if not m:
        return None
    core = tuple(int(x or 0) for x in m.groups()[:4])
    pre = m.group(5)
    if pre is None:
        return core, (1,)
    return core, (0,) + tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split("."))


def _gem_key(v: str):
    v = v.strip()
    if not re.match(r"\d", v):
        return None
    segs = re.findall(r"\d+|[a-zA-Z]+", v)
    nums, pre = [], []
    seen_alpha = False
    for s in segs:
        if s.isdigit() and not seen_alpha:
            nums.append(int(s))
        else:
            seen_alpha = True
            pre.append((0, int(s)) if s.isdigit() else (1, s.lower()))
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums), ((0,) + tuple(pre)) if pre else (1,)


_COMP_ORDER = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "c": 3, "stable": 4, "": 4, "pl": 5, "p": 5, "patch": 5}


def _composer_key(v: str):
    v = re.sub(r"^v", "", v.strip().lower()).split("+", 1)[0]
    m = re.fullmatch(r"(\d+(?:\.\d+)*)(?:[-._]?([a-z]+)[-._]?(\d*))?", v)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    q = _COMP_ORDER.get(m.group(2) or "", 4)
    return tuple(nums), (q, int(m.group(3) or 0))


def _pypi_cmp(a, b):
    from packaging.version import InvalidVersion, Version
    try:
        x, y = Version(a), Version(b)
    except InvalidVersion:
        return None
    return (x > y) - (x < y)


def _generic_key(v: str):
    parts = re.split(r"[.\-+_]", re.sub(r"^[vV]", "", str(v)))
    if not parts or not parts[0].isdigit():
        return None
    return tuple((0, int(x)) if x.isdigit() else (-1, x) for x in parts if x != "")


_KEYS = {"npm": _semver_key, "cargo": _semver_key, "go": _semver_key, "hex": _semver_key, "pub": _semver_key, "swift": _semver_key,
         "cocoapods": _gem_key, "gem": _gem_key, "maven": _maven_key, "nuget": _nuget_key, "composer": _composer_key}


def _cmp_keys(x, y):
    return (x > y) - (x < y)


def compare(eco: str, a: str, b: str):
    """-1, 0, 1, or None if either version cannot be read for this ecosystem."""
    a, b = str(a), str(b)
    if a == b:
        return 0
    if eco == "pypi":
        return _pypi_cmp(a, b)
    if eco in ("deb", "apk", "rpm", "opkg"):
        from .ospkg import CMP
        return CMP[eco](a, b)
    key = _KEYS.get(eco)
    if key is not None:
        ka, kb = key(a), key(b)
        if ka is None or kb is None:
            return None
        try:
            return _cmp_keys(ka, kb)
        except TypeError:
            return None
    ka, kb = _generic_key(a), _generic_key(b)
    if ka is None or kb is None:
        return None
    try:
        return _cmp_keys(ka, kb)
    except TypeError:
        return None

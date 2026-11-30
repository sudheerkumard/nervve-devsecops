# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Third-party code copied into a repository (jQuery, editors, UI plugins, bundles). Code analysis skips it: findings in
a vendored library are not actionable by the team, its known vulnerabilities are reported by dependency analysis, and
large libraries can take minutes each to analyse. Secrets detection still reads these files.

A file is treated as vendored when any of these hold:
  * it sits in a third-party directory (bower_components, third_party, ...);
  * it is a browser asset named after a well-known library (jquery-ui-1.10.4.js, bootstrap.min.css, ace.js, ...);
  * it is a script under a web-asset folder's lib / libs / plugins / vendor directory;
  * it is a script larger than 512 KB (a bundle), or larger than 20 KB and starts with a library licence banner.
"""
from __future__ import annotations

import functools
import os
import re

VENDOR_DIRS = {"bower_components", "jspm_packages", "third_party", "third-party", "thirdparty", "3rdparty", "vendors",
               "web_modules", "node_modules", "vendor"}
SKIP = {".git", ".venv", "venv", "__pycache__", ".tox", "site-packages"}
ASSET_EXT = (".js", ".mjs", ".cjs", ".css")
KNOWN = re.compile(
    r"^(?:jquery|bootstrap|angular|react(?:-dom)?|vue|lodash|underscore|backbone|moment|d3|chart|ace|codemirror|tinymce|"
    r"ckeditor|wysihtml5|bootstrap3-wysihtml5|select2|datatables|dataTables|highlight|prism|three|leaflet|popper|modernizr|"
    r"require|handlebars|mustache|knockout|ember|socket\.io|swagger-ui(?:-bundle|-standalone-preset)?|font-awesome|"
    r"fontawesome|bluebird|axios|immutable|rxjs|zone|core-js|polyfill|babel|regenerator|hammer|sweetalert2?|toastr|"
    r"summernote|quill|fullcalendar|plotly|echarts|highcharts|mathjax|katex|pdf|pdf\.worker|tether|isotope|masonry|"
    r"slick|owl\.carousel|swiper|aos|animate|normalize|materialize|bulma|foundation|semantic|uikit|alpine|htmx|"
    r"mode-\w+|theme-\w+|worker-\w+|ext-\w+)(?:[\w.@-]*)\.(?:min\.)?(?:js|mjs|css)$", re.I)
ASSET_DIR = re.compile(r"(^|/)(static|public|assets|wwwroot|webapp|web|www|resources|htdocs|site|dist|js|scripts)(/|$)", re.I)
LIB_DIR = re.compile(r"(^|/)(lib|libs|plugins|vendor|vendors|external|ext)(/|$)", re.I)
BANNER = re.compile(rb"^\s*/\*[!*][\s\S]{0,600}?(?:licen[cs]e|\(c\)|copyright|\bv?\d+\.\d+\.\d+)", re.I)


def reason(rel: str, path: str | None = None) -> str | None:
    rel = rel.replace(os.sep, "/")
    parts = rel.split("/")
    if any(p in VENDOR_DIRS for p in parts[:-1]):
        return "third-party directory"
    name = parts[-1]
    if not name.lower().endswith(ASSET_EXT):
        return None
    if KNOWN.match(name):
        return "known library"
    script = not name.lower().endswith(".css")
    if script and ASSET_DIR.search(rel) and LIB_DIR.search("/".join(parts[:-1])):
        return "web-asset library folder"
    if script and path:
        try:
            size = os.path.getsize(path)
            if size > 512 * 1024:
                return "large bundle"
            if size > 20 * 1024:
                with open(path, "rb") as fh:
                    if BANNER.match(fh.read(1024)):
                        return "library licence banner"
        except OSError:
            return None
    return None


@functools.lru_cache(maxsize=32)
def _find(root: str, _mtime: float) -> tuple[tuple[str, str], ...]:
    out = []
    for d, dirs, files in os.walk(root):
        for x in [x for x in dirs if x in VENDOR_DIRS]:                # record the directory, do not descend into it
            out.append((os.path.relpath(os.path.join(d, x), root).replace(os.sep, "/") + "/", "third-party directory"))
        dirs[:] = [x for x in dirs if x not in SKIP and x not in VENDOR_DIRS]
        for fn in files:
            p = os.path.join(d, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            r = reason(rel, p)
            if r:
                out.append((rel, r))
    return tuple(out)


def find(root: str) -> list[tuple[str, str]]:
    """(relative path, reason) for every vendored file under root. Cached per scan root."""
    try:
        mt = os.path.getmtime(root)
    except OSError:
        mt = 0.0
    return list(_find(os.path.abspath(root), mt))


def paths(root: str) -> set[str]:
    """Vendored files (directories excluded; callers skip those by name already)."""
    return {rel for rel, _ in find(root) if not rel.endswith("/")}

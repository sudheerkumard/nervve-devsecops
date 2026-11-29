# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Offline licence database: building it from a package index and filling licences in offline scans."""
import gzip
import importlib.util
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from myelin_engine import licence_db, sbom

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
INDEX = {
    "nuget.org": [{"name": "Newtonsoft.Json", "licenses": "MIT", "normalized_licenses": ["MIT"]},
                  {"name": "MongoDB.Driver", "licenses": "Apache-2.0", "normalized_licenses": ["Apache-2.0"]},
                  {"name": "Odd.Package", "licenses": "see LICENSE file", "normalized_licenses": ["Other"]},
                  {"name": "Dual.Package", "licenses": "MIT OR Apache-2.0", "normalized_licenses": ["MIT", "Apache-2.0"]}],
    "npmjs.org": [{"name": "jquery", "licenses": "MIT", "normalized_licenses": ["MIT"]}],
    "pypi.org": [{"name": "Django_Rest", "licenses": "BSD License", "normalized_licenses": ["BSD-3-Clause"]}],
}


class _Index(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        reg = u.path.split("/registries/")[1].split("/")[0]
        page = int(parse_qs(u.query).get("page", ["1"])[0])
        body = json.dumps(INDEX.get(reg, []) if page == 1 else []).encode()
        self.send_response(200 if reg in INDEX else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def index_url():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Index)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/api/v1"
    srv.shutdown()


def _builder(base):
    spec = importlib.util.spec_from_file_location("build_licence_pack", os.path.join(ROOT, "scripts", "build_licence_pack.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.BASE = base
    return mod


def test_build_pack_and_offline_fill(index_url, tmp_path, monkeypatch):
    mod = _builder(index_url)
    assert mod.main([str(tmp_path), "--top", "100", "--ecosystems", "nuget,npm,pypi,cargo"]) == 0
    doc = json.load(gzip.open(tmp_path / licence_db.FILE, "rt"))
    nuget = doc["ecosystems"]["nuget"]
    assert nuget["newtonsoft.json"] == "MIT" and nuget["dual.package"] == "MIT OR Apache-2.0"
    assert "odd.package" not in nuget                       # free text is not guessed
    assert doc["ecosystems"]["pypi"]["django-rest"] == "BSD-3-Clause"
    assert "cargo" not in doc["ecosystems"]                 # the index had nothing for it

    monkeypatch.setenv("MYELIN_LICENCE_DB", str(tmp_path / licence_db.FILE))
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    assert licence_db.lookup("nuget", "NEWTONSOFT.JSON") == "MIT" and licence_db.lookup("pypi", "django.rest") == "BSD-3-Clause"
    comps = [{"ecosystem": e, "name": n, "version": v, "license": lic, "purl": f"pkg:{e}/{n}@{v}"} for e, n, v, lic in (
        ("nuget", "MongoDB.Driver", "3.1.0", "unknown"), ("nuget", "Declared", "1.0", "BSD-2-Clause"),
        ("npm", "jquery", "3.7.1", "unknown"), ("npm", "left-pad", "1.0.0", "unknown"))]
    assert licence_db.fill(comps) == 2
    assert comps[0]["license"] == "Apache-2.0" and comps[0]["license_source"].startswith("offline licence database")
    assert comps[1]["license"] == "BSD-2-Clause" and "license_source" not in comps[1]   # the declared licence wins
    assert comps[3]["license"] == "unknown"
    doc = sbom.cyclonedx(comps, "x")
    lic = {c["name"]: c["licenses"] for c in doc["components"]}
    assert lic["MongoDB.Driver"] == [{"license": {"id": "Apache-2.0"}}] and lic["left-pad"] == []
    props = {p["name"]: p["value"] for p in doc["components"][0]["properties"]}
    assert props["myelin:licence-source"].startswith("offline licence database")


def test_unreachable_index_writes_nothing_and_succeeds(tmp_path):
    mod = _builder("http://127.0.0.1:9/api/v1")
    mod._get = lambda url, tries=4: None
    assert mod.main([str(tmp_path), "--top", "10", "--ecosystems", "nuget"]) == 0
    assert not (tmp_path / licence_db.FILE).exists()


def test_compound_licence_is_a_cyclonedx_expression():
    doc = sbom.cyclonedx([{"ecosystem": "npm", "name": "a", "version": "1", "purl": "pkg:npm/a@1", "license": "MIT OR Apache-2.0"}], "x")
    assert doc["components"][0]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Function-level reachability: is the vulnerable function called, not just the package imported?"""
from myelin_engine import reachability as R


def _sca(pkg, eco, syms=None, **kw):
    return {"engine": "sca", "package": pkg, "ecosystem": eco, "vulnerable_functions": syms, "reachable": True, **kw}


def test_symbols_structured_and_text():
    go = {"affected": [{"package": {"name": "golang.org/x/net"},
                        "ecosystem_specific": {"imports": [{"path": "golang.org/x/net/html", "symbols": ["Parse"]}]}}]}
    assert R.symbols(go, "go", "golang.org/x/net")["structured"] == ["Parse"]
    txt = {"summary": "Prototype pollution in `zipObjectDeep()`", "details": "Use `npm` to upgrade. `1.2.3`",
           "affected": [{"package": {"name": "lodash"}}]}
    s = R.symbols(txt, "npm", "lodash")
    assert s["advisory"] == ["zipObjectDeep"] and s["structured"] == []


def test_function_called_not_called_and_not_imported(tmp_path):
    (tmp_path / "app.js").write_text("const _ = require('lodash');\nconst o = _.zipObjectDeep(keys, vals);\n")
    (tmp_path / "main.go").write_text('import "golang.org/x/net/html"\nfunc f() { html.NewTokenizer(r) }\n')
    src = R.index(str(tmp_path))
    called = R.assess(src, _sca("lodash", "npm"), {"structured": [], "advisory": ["zipObjectDeep"]}, True)
    assert called["level"] == "function" and called["calls"][0]["file"] == "app.js" and called["calls"][0]["line"] == 2
    unused = R.assess(src, _sca("golang.org/x/net", "go"), {"structured": ["Parse"], "advisory": []}, True)
    assert unused["level"] == "function_not_called"
    none = R.assess(src, _sca("express", "npm"), None, False)
    assert none["level"] == "not_imported"
    tran = R.assess(src, _sca("minimist", "npm", dependency_type="transitive", introduced_by="mkdirp"), None, None)
    assert tran["level"] == "transitive"


def test_apply_sets_reachable_and_evidence(tmp_path):
    (tmp_path / "svc.py").write_text("import yaml\n\ndef load(s):\n    return yaml.load(s)\n")
    (tmp_path / "other.py").write_text("import requests\nrequests.get('https://example.org')\n")
    fs = [_sca("pyyaml", "pypi", {"structured": ["yaml.load"], "advisory": []}, evidence="pyyaml 5.3"),
          _sca("requests", "pypi", {"structured": ["requests.sessions.Session.send_raw"], "advisory": []})]
    counts = R.apply(str(tmp_path), fs)
    assert {k: v for k, v in counts.items() if k != "entrypoint"} == {"function": 1, "function_not_called": 1}
    assert fs[0]["reachable"] is True and "calls yaml.load at svc.py:4" in fs[0]["evidence"]
    assert fs[1]["reachable"] is False


def test_definitions_and_comments_are_not_calls(tmp_path):
    (tmp_path / "a.py").write_text("import yaml\n# yaml.load(x) is unsafe\ndef load(s):\n    return s\n")
    r = R.assess(R.index(str(tmp_path)), _sca("pyyaml", "pypi"), {"structured": ["yaml.load"], "advisory": []}, True)
    assert r["level"] == "function_not_called"

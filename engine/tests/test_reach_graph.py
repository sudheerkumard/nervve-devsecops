# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Entry-point-aware reachability: is a function-reachable call site reached from an application entry point?"""
from myelin_engine import reach_graph as RG

# a small Python app: app.py (route) -> handlers.py -> util.py (calls the vulnerable yaml.load); dead.py is unused
PY = {"pypi": [
    ("app.py", "from flask import Flask\nimport handlers\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    return handlers.go()\n"),
    ("handlers.py", "import util\ndef go():\n    return util.parse('a: 1')\n"),
    ("util.py", "import yaml\ndef parse(s):\n    return yaml.load(s)\n"),
    ("dead.py", "import yaml\ndef never():\n    return yaml.load('x')\n"),
]}


def _finding(call_file):
    return {"engine": "sca", "package": "pyyaml", "ecosystem": "PyPI",
            "reachability": {"level": "function", "calls": [{"symbol": "yaml.load", "file": call_file, "line": 3, "test": False}]}}


def test_entry_files_detected():
    assert RG.entry_files(PY)["pypi"] == {"app.py"}


def test_python_import_edges():
    edges = RG._py_edges(PY["pypi"])
    assert "handlers.py" in edges["app.py"] and "util.py" in edges["handlers.py"]


def test_entry_point_reaches_the_call_site():
    f = _finding("util.py")
    counts = RG.enrich(PY, [f])
    ep = f["reachability"]["entrypoint"]
    assert ep["reachable"] is True and ep["path"] == ["app.py", "handlers.py", "util.py"]
    assert f["reachability"]["confidence"] == "high" and f["exposure"] == "entrypoint"
    assert counts["reached"] == 1


def test_dead_code_call_is_not_reached_from_an_entry_point():
    f = _finding("dead.py")                       # nothing imports dead.py
    RG.enrich(PY, [f])
    ep = f["reachability"]["entrypoint"]
    assert ep["reachable"] is False and "no static path" in ep["note"]
    # never marked safe — the finding keeps its status
    assert f["reachability"]["level"] == "function"


def test_js_relative_import_resolution():
    js = {"npm": [
        ("server.js", "const h = require('./routes/handler')\napp.get('/', h)\napp.listen(3000)\n"),
        ("routes/handler.js", "const lib = require('lodash')\nmodule.exports = () => lib.merge({}, {})\n"),
    ]}
    edges = RG._js_edges(js["npm"])
    assert "routes/handler.js" in edges["server.js"]
    assert RG.entry_files(js)["npm"] == {"server.js"}

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Cross-function taint analysis (Python and Java)."""
import pytest

from myelin_engine import taint_java, taint_py


def _w(tmp_path, files):
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return str(tmp_path)


def _kinds(found):
    return sorted({f["rule_id"].rsplit(".", 1)[1] for f in found})


def test_python_flow_across_files(tmp_path):
    root = _w(tmp_path, {
        "util.py": "import os\ndef run(c):\n    os.system(c)\n",
        "app.py": "from flask import request\nfrom util import run\ndef view():\n    run(request.args.get('x'))\n",
    })
    found = taint_py.analyse(root)
    assert _kinds(found) == ["cmd"]
    assert found[0]["file"] == "util.py" and found[0]["dataflow"]["steps"]


def test_python_sanitiser_constants_and_guards(tmp_path):
    root = _w(tmp_path, {"a.py": (
        "import os, shlex\nfrom flask import request\n"
        "def a():\n    os.system('echo ' + shlex.quote(request.args.get('x')))\n"
        "def b():\n    v = request.args.get('x')\n    if 1 > 2:\n        v = request.args.get('y')\n    else:\n        v = 'safe'\n    os.system(v)\n"
        "def c():\n    v = request.args.get('x')\n    if not v.isalnum():\n        return\n    os.system(v)\n"
        "def d():\n    l = [request.args.get('x'), 'ok']\n    os.system(l.pop())\n"
        "def e():\n    d = {'a': request.args.get('x'), 'b': 'ok'}\n    os.system(d['b'])\n"
    )})
    assert taint_py.analyse(root) == []


def test_python_unsanitised_is_found(tmp_path):
    root = _w(tmp_path, {"a.py": "import os\nfrom flask import request\ndef a():\n    v = request.args.get('x')\n    os.system('ls ' + v)\n"})
    f = taint_py.scan_path(root, "r")
    assert len(f) == 1 and f[0]["severity"] == "critical" and f[0]["dataflow"] is True and f[0]["repo"] == "r"


@pytest.mark.skipif(not taint_java.available(), reason="tree-sitter-java not installed")
def test_java_flow_and_precision(tmp_path):
    root = _w(tmp_path, {"A.java": (
        "class A { void f(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
        "  String p = request.getParameter(\"x\");\n"
        "  String bad = new H().id(p);\n"
        "  Runtime.getRuntime().exec(\"echo \" + bad);\n"
        "  int n = 86; String bar;\n"
        "  if ((7 * 42) - n > 200) bar = \"fixed\"; else bar = p;\n"
        "  Runtime.getRuntime().exec(\"echo \" + bar);\n"
        "  java.util.HashMap<String,Object> m = new java.util.HashMap<String,Object>();\n"
        "  m.put(\"a\", \"ok\"); m.put(\"b\", p);\n"
        "  String safe = (String) m.get(\"a\");\n"
        "  response.getWriter().println(safe);\n"
        "  response.getWriter().println(org.owasp.encoder.Encode.forHtml(p));\n"
        " }\n"
        " class H { String id(String s) { return s; } } }\n")})
    found = taint_java.analyse(root)
    assert [(f["rule_id"].rsplit(".", 1)[1], f["line"]) for f in found] == [("cmd", 4)]


@pytest.mark.skipif(not taint_java.available(), reason="tree-sitter-java not installed")
def test_java_sql_and_path(tmp_path):
    root = _w(tmp_path, {"B.java": (
        "class B { void f(HttpServletRequest request) throws Exception {\n"
        "  String p = request.getParameter(\"id\");\n"
        "  stmt.executeQuery(\"select * from t where id=\" + p);\n"
        "  new java.io.File(\"/data/\" + p);\n"
        "  stmt.executeQuery(\"select 1\");\n }\n}\n")})
    assert _kinds(taint_java.analyse(root)) == ["path", "sql"]

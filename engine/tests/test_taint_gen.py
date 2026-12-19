# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Multi-language taint engine: labelled safe and vulnerable cases per language, catalogue sanity, and guard handling."""
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "taint_cases"))
from cases import CASES  # noqa: E402

from myelin_engine import taint_gen  # noqa: E402

pytestmark = pytest.mark.skipif(not taint_gen.available(), reason="tree-sitter grammars not installed")


@pytest.mark.parametrize("lang,fn,src,expected", CASES, ids=[f"{c[0]}:{c[1]}" for c in CASES])
def test_labelled_case(tmp_path, lang, fn, src, expected):
    if not taint_gen.available(lang):
        pytest.skip(f"{lang} grammar not installed")
    (tmp_path / fn).write_text(src)
    got = {f["rule_id"].rsplit(".", 1)[1] for f in taint_gen.analyse(str(tmp_path))}
    if expected:
        assert expected <= got, f"missed {expected - got}, got {got}"
    else:
        assert not got, f"false positive: {got}"


def test_catalogues_are_valid():
    base = os.path.join(os.path.dirname(taint_gen.__file__), "data", "taint")
    for name in os.listdir(base):
        data = json.load(open(os.path.join(base, name)))
        for e in data.get("sinks", []):
            assert e["kind"] in taint_gen.SINK_INFO, (name, e["kind"])
            re.compile(e["re"])
        for key in ("sources", "source_calls"):
            for rx in data.get(key, []):
                re.compile(rx)
        for e in data.get("sanitisers", []):
            re.compile(e["re"])


def test_flow_across_files_and_calls(tmp_path):
    (tmp_path / "util.php").write_text("<?php function run($c){ system('ls '.$c); }")
    (tmp_path / "page.php").write_text("<?php require 'util.php'; run($_GET['d']);")
    found = taint_gen.analyse(str(tmp_path))
    assert [(f["file"], f["rule_id"].rsplit(".", 1)[1]) for f in found] == [("util.php", "cmd")]
    assert found[0]["dataflow"]["steps"]


def test_scan_path_shape(tmp_path):
    (tmp_path / "a.js").write_text("app.get('/',(req,res)=>{ eval(req.body.c); });")
    f = taint_gen.scan_path(str(tmp_path), "r")
    assert len(f) == 1 and f[0]["severity"] == "critical" and f[0]["dataflow"] is True and f[0]["repo"] == "r"


def test_branch_joins_keep_taint_unless_checked(tmp_path):
    (tmp_path / "a.php").write_text("<?php $x=$_GET['x']; if($_GET['m']){ $x='safe'; } system($x);")
    (tmp_path / "b.php").write_text("<?php $x=$_GET['x']; if($_GET['m']){ $x='safe'; } else { $x='also'; } system($x);")
    kinds = {f["file"] for f in taint_gen.analyse(str(tmp_path))}
    assert kinds == {"a.php"}


def test_ot_rule_pack_loads():
    import yaml
    path = os.path.join(os.path.dirname(taint_gen.__file__), "rules", "sast", "ot_iiot.yaml")
    rules = yaml.safe_load(open(path))["rules"]
    assert len(rules) >= 8 and all(r["id"].startswith("nervve.ot.") for r in rules)
    head = open(path).read(400)
    assert "Copyright (c) 2026 Sudheer Kumar." in head and "not derived" in open(path).read(800)


def test_php_include_shares_globals(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "index.php").write_text("<?php\nrequire_once ROOT . \"src/{$f}\";\necho $html;\n")
    (tmp_path / "src" / "low.php").write_text("<?php\n$html .= $_GET['name'];\n")
    got = taint_gen.analyse(str(tmp_path))
    assert any(f["file"] == "index.php" and f["rule_id"].endswith(".html") for f in got)
    assert not any(f["file"] == "index.php" for f in taint_gen.analyse(_safe(tmp_path)))


def _safe(tmp_path):
    (tmp_path / "src" / "low.php").write_text("<?php\n$html .= htmlspecialchars($_GET['name']);\n")
    return str(tmp_path)

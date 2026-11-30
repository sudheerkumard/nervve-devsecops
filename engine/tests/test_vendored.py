# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Third-party libraries copied into a repository are left out of code analysis; the scan says so."""
from myelin_engine import builtin_rules, coverage, orchestrator, vendored, verify


def _write(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def test_detection(tmp_path):
    big = "/*! Acme Widgets v2.3.1 | MIT License */\n" + "var x = 1;\n" * 3000
    _write(tmp_path, {
        "src/main/resources/static/js/libs/jquery-ui-1.10.4.js": "el.innerHTML = location.hash;\n",
        "web/static/plugins/editor/editor.js": "eval(input)\n",
        "public/js/widgets.js": big,
        "third_party/foo/bar.py": "eval(x)\n",
        "src/app/main.js": "el.innerHTML = location.hash;\n",
        "lib/acme/client.rb": "eval(params[:x])\n",                                  # Ruby lib/ is first-party
    })
    v = dict(vendored.find(str(tmp_path)))
    assert v["src/main/resources/static/js/libs/jquery-ui-1.10.4.js"] == "known library"
    assert v["web/static/plugins/editor/editor.js"] == "web-asset library folder"
    assert v["public/js/widgets.js"] == "library licence banner"
    assert v["third_party/"] == "third-party directory"
    assert "src/app/main.js" not in v and "lib/acme/client.rb" not in v
    files = {f["file"] for f in builtin_rules.scan_path(str(tmp_path), "r")}
    assert "src/app/main.js" in files and "src/main/resources/static/js/libs/jquery-ui-1.10.4.js" not in files
    argv = orchestrator._sast_argv("opengrep")(str(tmp_path))
    assert "src/main/resources/static/js/libs/jquery-ui-1.10.4.js" in argv and "--exclude-minified-files" in argv
    inv = coverage.inventory(str(tmp_path))
    assert "public/js/widgets.js" in inv["vendored"]


def test_summary_ignores_meta_findings():
    # scanner-error records carry no verdict; the scan must not fail at the end because of them
    fs = [{"engine": "meta", "verification": "Rerun the scan"}, {"engine": "sast", "verification": {"verdict": "likely"}}]
    assert verify.summary(fs)["likely"] == 1

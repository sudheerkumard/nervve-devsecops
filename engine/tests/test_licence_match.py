# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
import gzip
import json
import os

from myelin_engine import licence_match, licence_scan

DATA = os.path.join(os.path.dirname(licence_match.__file__), "data", "licence_texts.json.gz")
TEXTS = json.load(gzip.open(DATA, "rt", encoding="utf-8"))


def test_standard_texts_match_themselves_whatever_the_copyright_line():
    for spdx in ("MIT", "BSD-3-Clause", "Apache-2.0", "MPL-2.0", "ISC"):
        m = licence_match.best("Copyright (c) 2024 Example Ltd\n\n" + TEXTS[spdx])
        assert m and m["spdx"] == spdx and m["status"] == "exact"


def test_changed_and_extended_licences_are_not_exact():
    m = licence_match.best(TEXTS["MIT"].replace("without restriction", "for non-commercial use only"))
    assert m["spdx"] == "MIT" and m["status"] == "modified" and "non" in m["restricting_words"]
    ext = licence_match.best(TEXTS["MIT"] + "\n\nCommons Clause: you may not sell the Software or host it as a paid service.")
    assert ext["status"] in ("modified", "plus_terms") and ext["restricting_words"]
    assert licence_match.added_wording(TEXTS["MIT"] + "\n\nYou may not sell the Software or host it as a paid service.", "MIT")
    assert licence_match.best("this is ordinary text that is long enough to be compared but is not any licence at all really") is None


def test_one_word_restriction_in_a_long_licence_is_still_caught():
    m = licence_match.best(TEXTS["BSD-3-Clause"].replace("are permitted", "are not permitted"))
    assert m["status"] == "modified" and m["restricting_words"] == ["not"]


def test_licence_scan_reports_changed_text_and_incompatible_pair(tmp_path):
    (tmp_path / "LICENSE").write_text("Copyright 2024 A\n\n" + TEXTS["MIT"])
    v = tmp_path / "vendor" / "x"; v.mkdir(parents=True)
    (v / "LICENSE").write_text(TEXTS["MIT"].replace("without restriction", "for non-commercial use only"))
    comps = [{"name": "a", "license": "GPL-2.0-only"}, {"name": "b", "license": "Apache-2.0"}, {"name": "c", "license": "MIT"},
             {"name": "t", "license": "EPL-2.0", "scope": "dev"}]
    out = licence_scan.findings(str(tmp_path), "r", comps)
    by = {f["rule_id"]: f for f in out}
    assert by["NM-LIC-105"]["severity"] == "medium" and by["NM-LIC-105"]["file"] == "vendor/x/LICENSE"
    pairs = [f for f in out if f["rule_id"] == "NM-LIC-106"]
    assert len(pairs) == 1 and "Apache-2.0" in pairs[0]["title"] and "GPL-2.0-only" in pairs[0]["title"]   # the dev-only EPL is not counted


def test_conflict_graph_is_symmetric_and_leaves_permissive_alone():
    assert licence_scan.incompatible_pairs({"MIT": ["a"], "BSD-3-Clause": ["b"], "Apache-2.0": ["c"], "GPL-3.0-only": ["d"]}) == []
    assert licence_scan.incompatible_pairs({"GPL-2.0-only": ["a"], "GPL-3.0-only": ["b"]}) == [("GPL-2.0-only", "GPL-3.0-only")]

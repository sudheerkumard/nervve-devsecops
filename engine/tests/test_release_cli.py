# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Test and coverage report parsing for `myelin quality`."""
import json

from myelin_engine import release_cli as RC


def test_junit(tmp_path):
    (tmp_path / "a.xml").write_text('<testsuites><testsuite name="a" tests="10" failures="1" errors="1" skipped="2"/>'
                                    '<testsuite name="b"><testcase name="x"/><testcase name="y"><failure/></testcase>'
                                    '<testcase name="z"><skipped/></testcase></testsuite></testsuites>')
    (tmp_path / "b.xml").write_text('<testsuite tests="5" failures="0" errors="0"/>')
    assert RC.junit_totals([str(tmp_path / "a.xml"), str(tmp_path / "b.xml")]) == {"total": 18, "failed": 3, "skipped": 3}


def test_coverage_formats(tmp_path):
    (tmp_path / "cobertura.xml").write_text('<coverage line-rate="0.8" lines-covered="80" lines-valid="100"/>')
    assert RC.coverage_percent([str(tmp_path / "cobertura.xml")]) == 80.0
    (tmp_path / "jacoco.xml").write_text('<report name="x"><counter type="INSTRUCTION" missed="9" covered="1"/>'
                                         '<counter type="LINE" missed="25" covered="75"/></report>')
    assert RC.coverage_percent([str(tmp_path / "jacoco.xml")]) == 75.0
    (tmp_path / "lcov.info").write_text("SF:a.js\nLF:10\nLH:7\nend_of_record\nSF:b.js\nLF:10\nLH:9\nend_of_record\n")
    assert RC.coverage_percent([str(tmp_path / "lcov.info")]) == 80.0
    (tmp_path / "cov.json").write_text(json.dumps({"totals": {"covered_lines": 30, "num_statements": 40}}))
    (tmp_path / "summary.json").write_text(json.dumps({"total": {"lines": {"covered": 10, "total": 10}}}))
    assert RC.coverage_percent([str(tmp_path / "cov.json"), str(tmp_path / "summary.json")]) == 80.0

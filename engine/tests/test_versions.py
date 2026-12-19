# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
import pytest

from myelin_engine import advisories, versions

ORDER = [
    ("npm", "1.0.0-rc.1", "1.0.0", -1), ("npm", "1.0.0-alpha", "1.0.0-beta", -1), ("npm", "1.0.0-beta.2", "1.0.0-beta.11", -1),
    ("npm", "v2.0.0", "2.0.0", 0), ("npm", "1.10.0", "1.9.0", 1),
    ("maven", "1.0-rc1", "1.0", -1), ("maven", "1.0", "1.0.0", 0), ("maven", "1.0-SNAPSHOT", "1.0", -1), ("maven", "1.0.Final", "1.0", 0),
    ("maven", "1.0-sp1", "1.0", 1), ("maven", "2.9.10.8", "2.9.10.7", 1), ("maven", "1.0-alpha-2", "1.0-beta-1", -1), ("maven", "5.3.20", "5.3.9", 1),
    ("nuget", "1.0.0.0", "1.0.0", 0), ("nuget", "1.0.0-beta", "1.0.0", -1), ("nuget", "4.5.2", "4.5.10", -1),
    ("gem", "1.0.0.pre", "1.0.0", -1), ("gem", "1.0", "1.0.0", 0), ("gem", "2.3.0.rc1", "2.3.0", -1), ("gem", "1.10", "1.9", 1),
    ("composer", "1.0.0-patch1", "1.0.0", 1), ("composer", "1.0.0-RC1", "1.0.0", -1), ("composer", "1.0.0-beta", "1.0.0-alpha", 1), ("composer", "v1.2", "1.2.0", 0),
    ("pypi", "1.0rc1", "1.0", -1), ("cargo", "0.9.0", "0.10.0", -1), ("go", "v1.2.3", "v1.10.0", -1), ("go", "v0.0.0-20200101000000-abcdef", "v0.0.1", -1),
    ("deb", "1.0-1", "1.0-2", -1), ("rpm", "1.0-1.el8", "1.0-2.el8", -1),
]


@pytest.mark.parametrize("eco,a,b,want", ORDER)
def test_order(eco, a, b, want):
    assert versions.compare(eco, a, b) == want
    assert versions.compare(eco, b, a) == -want


def test_unreadable_versions_are_not_guessed():
    assert versions.compare("maven", "abc", "1.0") is None
    assert advisories._comparison("maven", "abc", "1.0") is None


def test_range_uses_ecosystem_order():
    rule = {"key": "maven:g:a", "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}
    c = {"ecosystem": "maven", "name": "g:a", "version": "2.0-rc1"}
    assert advisories._matches(rule, c)[0] is True            # a release candidate of the fixed version is still inside the range
    assert advisories._matches(rule, dict(c, version="2.0"))[0] is False
    assert advisories._matches(rule, dict(c, version="2.0.0"))[0] is False


def test_names_compare_without_case_or_separator_noise():
    assert advisories.package_key("cargo", "Serde_Json") == advisories.package_key("cargo", "serde-json")
    assert advisories.package_key("npm", "LoDash") == advisories.package_key("npm", "lodash")

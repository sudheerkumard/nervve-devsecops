# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Licence fields as SBOM generators really write them: placeholders, URLs and names in words."""
import json

import pytest

from myelin_engine import license_policy as L
from myelin_engine import sbom_analysis as S


@pytest.mark.parametrize("name,url,expected", [
    ("Unknown - See URL", "https://github.com/dotnet/corefx/blob/master/LICENSE.TXT", "MIT"),
    ("Unknown - See URL", "https://raw.githubusercontent.com/aspnet/AspNetCore/2.0.0/LICENSE.txt", "Apache-2.0"),
    ("Unknown - See URL", "https://licenses.nuget.org/MIT%20OR%20Apache-2.0", "MIT OR Apache-2.0"),
    ("Unknown - See URL", "http://go.microsoft.com/fwlink/?LinkId=329770", "LicenseRef-MS-NET-Library"),
    ("See license", "https://opensource.org/licenses/BSD-3-Clause", "BSD-3-Clause"),
    (None, "https://www.gnu.org/licenses/lgpl-3.0.html", "LGPL-3.0-only"),
    ("MIT License", None, "MIT"),
    ("Apache License, Version 2.0", None, "Apache-2.0"),
    ("Apache-2.0 OR MIT", None, "Apache-2.0 OR MIT"),
    ("Unknown - See URL", "https://github.com/someone/lib/blob/master/LICENSE", None),
    ("LICENSE.txt", None, None),
    ("NOASSERTION", None, None),
])
def test_normalise(name, url, expected):
    assert L.normalise(name, url)["expression"] == expected


def test_licence_text_fingerprints():
    assert L.licence_from_text("Permission is hereby granted, free of charge, to any person obtaining a copy") == "MIT"
    assert L.licence_from_text("Apache License\n   Version 2.0, January 2004") == "Apache-2.0"
    assert L.licence_from_text("GNU LESSER GENERAL PUBLIC LICENSE\n Version 2.1, February 1999") == "LGPL-2.1-only"
    assert L.licence_from_text("hello") is None


def _rec(components):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components}
    return S.analyse("t", [("a.json", json.dumps(doc).encode())], vulnerabilities=False)


def test_placeholders_are_not_invalid_expressions(monkeypatch):
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    lic = lambda name, url=None: [{"license": {k: v for k, v in (("name", name), ("url", url)) if v}}]  # noqa: E731
    rec = _rec([
        {"type": "library", "name": "System.Threading", "version": "4.3.0", "purl": "pkg:nuget/System.Threading@4.3.0",
         "licenses": lic("Unknown - See URL", "https://github.com/dotnet/corefx/blob/master/LICENSE.TXT")},
        {"type": "library", "name": "Acme.Internal.TimeZones", "version": "2.4.1", "purl": "pkg:nuget/Acme.Internal.TimeZones@2.4.1",
         "licenses": lic("Unknown - See URL", "https://github.com/x/TimeZoneConverter/blob/master/LICENSE")},
        {"type": "library", "name": "System.Text.Encoding", "version": "4.0.11", "purl": "pkg:nuget/System.Text.Encoding@4.0.11",
         "licenses": lic("Unknown - See URL", "http://go.microsoft.com/fwlink/?LinkId=329770")},
        {"type": "library", "name": "Bar", "version": "1.0", "purl": "pkg:nuget/Bar@1.0", "licenses": lic("Acme Commercial Terms")},
    ])
    rows = {r["package"]: r for r in rec["licences"]}
    assert not any(r["category"] == "invalid" for r in rows.values())
    assert rows["System.Threading"]["decision"] == "allow" and rows["System.Threading"]["license_source"] == "licence URL"
    tz = rows["Acme.Internal.TimeZones"]
    assert tz["decision"] == "review" and tz["license_url"].endswith("/LICENSE") and "only a licence URL" in tz["reason"]
    assert rows["System.Text.Encoding"]["category"] == "proprietary"
    assert rows["Bar"]["category"] == "unmapped_name"
    assert "licence URL" in S.render_html(rec)


def test_real_malformed_expression_is_still_invalid(monkeypatch):
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    rec = _rec([{"type": "library", "name": "Q", "version": "1", "purl": "pkg:npm/q@1",
                 "licenses": [{"expression": "MIT OR (Apache-2.0"}]}])
    assert rec["licences"][0]["category"] == "invalid"

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Keep the console registry, compiled console and user guide in step."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _nav(source):
    return json.loads(re.search(r"const NAV = (\[.*?\]);", source, re.S).group(1))


def test_console_navigation_and_guide_cover_every_registered_route():
    template = (ROOT / "console/console.template.html").read_text(encoding="utf-8")
    guide = (ROOT / "docs/CONSOLE-GUIDE.md").read_text(encoding="utf-8")
    nav = _nav(template)
    routes = {item[0] for _, items in nav for item in items}
    enterprise = ROOT / "backend/app/enterprise/console_views.js"
    if enterprise.exists():
        # The Enterprise build replaces its navigation group with actual routes.
        ent = enterprise.read_text(encoding="utf-8")
        match = re.search(r"items = (\[\[.*?\]\]);", ent, re.S)
        assert match
        routes.update(item[0] for item in json.loads(match.group(1)))
    documented = set(re.findall(r"<!-- route:(\w+) -->", guide))
    assert routes <= documented, "Missing guide sections: " + ", ".join(sorted(routes - documented))
    assert "Console user guide: CONSOLE-GUIDE.md" in (ROOT / "mkdocs.yml").read_text(encoding="utf-8")


def test_console_uses_shared_disclosures_and_preserves_registry():
    template = (ROOT / "console/console.template.html").read_text(encoding="utf-8")
    built = (ROOT / "console/index.html").read_text(encoding="utf-8")
    for source in (template, built):
        assert "function navStructure(groups)" in source
        assert 'data-nav-key="' in source
        assert "aria-current=" in source
        assert "Expand all" in source and "Collapse all" in source
        assert "myelin.nav.open.v1" in source
        assert "function renderNav(cur)" in source
        assert _nav(source) == _nav(template)
        assert "CONSOLE-GUIDE.md" in source

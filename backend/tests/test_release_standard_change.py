# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Pre-approved standard changes: a promotion that matches a catalogue template, with every automated check green,
is approved without the CAB; anything outside the template still needs the change advisory board."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from app import releases as R  # noqa: E402
from test_releases import SHA, Store, gate_ok  # noqa: E402

# a minimal stage that takes CAB approval and no code coverage gate, so the test can focus on standard-change matching
STAGES = [{"name": "auto", "label": "Auto", "after": [], "approvals": {"mode": "change", "count": 0},
           "quality": {"required": False}}]


def _setup(templates, findings=None):
    s = Store()
    R.save_stages(s, STAGES, "admin")
    if templates is not None:
        R.save_standard_changes(s, templates, "admin")
    s._findings = findings or []
    return s


def test_matching_template_pre_approves_without_cab():
    s = _setup([{"name": "Routine web deploy", "repos": ["shop*"], "stages": ["auto"]}])
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "auto"}, "dev", security_gate=gate_ok)
    assert p["status"] == "approved"
    assert p.get("standard_change", {}).get("name") == "Routine web deploy"
    cab = [a for a in p["approvals"] if a.get("source") == "change" and a.get("standard")]
    assert len(cab) == 1 and cab[0]["change_id"] == "STD:Routine web deploy"


def test_no_template_means_the_cab_is_still_required():
    s = _setup([])
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "auto"}, "dev", security_gate=gate_ok)
    assert p["status"] == "awaiting_approval"
    assert "standard_change" not in p


def test_repo_outside_the_template_is_not_pre_approved():
    s = _setup([{"name": "Only billing", "repos": ["billing*"], "stages": ["auto"]}])
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "auto"}, "dev", security_gate=gate_ok)
    assert p["status"] == "awaiting_approval"


def test_open_findings_over_the_template_limit_block_pre_approval():
    # the stage gate allows mediums, but the standard-change template forbids them, so the CAB is still required
    s = _setup([{"name": "Low risk", "repos": ["shop*"], "stages": ["auto"], "max_open": {"medium": 0}}],
               findings=[{"repo": "shop", "status": "open", "engine": "sast", "severity": "medium"}])
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "auto"}, "dev", security_gate=gate_ok)
    assert not any(c["status"] == "fail" for c in p["checks"] if c["id"] != "approvals")   # stage gate itself is green
    assert p["status"] == "awaiting_approval"      # but the template's stricter limit disqualifies the standard change


def test_idempotent_across_re_evaluation():
    s = _setup([{"name": "Routine", "repos": ["shop*"], "stages": ["auto"]}])
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "auto"}, "dev", security_gate=gate_ok)
    p = R.refresh(s, R.get(s, p["id"]), "dev", security_gate=gate_ok)
    p = R.refresh(s, R.get(s, p["id"]), "dev", security_gate=gate_ok)
    std = [a for a in p["approvals"] if a.get("standard")]
    assert len(std) == 1 and p["status"] == "approved"        # not duplicated on every refresh


def test_hotfix_does_not_use_the_standard_change_path():
    s = _setup([{"name": "Routine", "repos": ["shop*"], "stages": ["auto"]}])
    assert R.match_standard_change(s, {"repo": "shop", "hotfix": True, "binding": "b"},
                                   R.stage(s, "auto"), [{"id": "x", "status": "pass"}]) is None

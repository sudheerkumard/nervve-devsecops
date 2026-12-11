# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""GitHub settings posture: the controls that decide whether the release gate can be bypassed."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from myelin_engine import github_settings as G, release_cli  # noqa: E402

GOOD = {
    "rules": [{"type": "pull_request", "parameters": {"required_approving_review_count": 2, "require_last_push_approval": True}},
              {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "RAT Flea DevSec gate"}]}},
              {"type": "non_fast_forward"}],
    "bypass_actors": [],
    "environments": [{"name": "production", "protection_rules": [{"type": "required_reviewers", "reviewers": [{"id": 1}]}],
                      "deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False}}],
    "workflow_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
    "actions_permissions": {"enabled": True, "allowed_actions": "selected"},
    "runner_groups": [{"name": "prod", "visibility": "selected", "allows_public_repositories": False}],
    "security_and_analysis": {"secret_scanning_push_protection": {"status": "enabled"}},
}


def ids(s):
    return sorted(f["rule_id"] for f in G.assess(s, "o/shop"))


def test_a_well_set_up_repository_has_no_findings():
    assert ids(GOOD) == []


def test_weak_settings_are_each_reported():
    bad = {"rules": [], "environments": [{"name": "prod-eu", "protection_rules": [], "deployment_branch_policy": None}],
           "workflow_permissions": {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True},
           "actions_permissions": {"enabled": True, "allowed_actions": "all"},
           "runner_groups": [{"name": "default", "visibility": "all"}],
           "security_and_analysis": {"secret_scanning_push_protection": {"status": "disabled"}}}
    assert ids(bad) == ["NM-GH-001", "NM-GH-006", "NM-GH-007", "NM-GH-008", "NM-GH-009", "NM-GH-010", "NM-GH-011", "NM-GH-012"]
    s = json.loads(json.dumps(GOOD))
    s["rules"][0]["parameters"] = {"required_approving_review_count": 1}
    s["rules"][1]["parameters"] = {"required_status_checks": [{"context": "build"}]}
    s["bypass_actors"] = [{"actor_type": "RepositoryRole"}]
    assert ids(s) == ["NM-GH-003", "NM-GH-004", "NM-GH-005"]
    s["rules"][0]["parameters"]["required_approving_review_count"] = 0
    assert "NM-GH-002" in ids(s)


def test_sections_not_collected_are_not_findings():
    assert ids({"repo": "o/x"}) == []


def test_collect_reads_the_api_and_skips_what_the_token_cannot_see():
    seen = []

    def fetch(path):
        seen.append(path)
        return {"/repos/o/shop": {"default_branch": "main"},
                "/repos/o/shop/rules/branches/main": GOOD["rules"],
                "/repos/o/shop/environments": {"environments": GOOD["environments"]}}.get(path)
    s = G.collect("o/shop", "t", fetch=fetch)
    assert s["rules"] == GOOD["rules"] and "workflow_permissions" not in s and "runner_groups" not in s
    assert ids(s) == []


def test_cli_fails_at_the_chosen_level(tmp_path, capsys):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"rules": []}))
    import argparse
    ap = argparse.ArgumentParser()
    release_cli.add_arguments(ap.add_subparsers(dest="cmd"))
    run = lambda *x: release_cli.COMMANDS["github-posture"](ap.parse_args(["github-posture", "--repo", "o/shop", "--settings", str(p), *x]))  # noqa: E731
    assert run() == 1 and run("--fail-on", "critical") == 0
    assert "NM-GH-001" in capsys.readouterr().out

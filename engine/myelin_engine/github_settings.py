# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""GitHub settings posture: the controls a workflow file cannot show.

The release gate is only as strong as the repository around it. These checks read the settings that decide whether the
gate can be bypassed: branch rules, who may approve, protected environments, the default token, which actions may run
and where jobs run. Input is a dict gathered from the GitHub REST API (`collect`), so the checks themselves need no
network and can be run on a saved export."""
from __future__ import annotations

import json
import urllib.request

RULES = {
    "NM-GH-001": ("Default branch has no ruleset or branch protection", "high", "CICD-SEC-1",
                  "Protect the default branch with a ruleset: pull request required, status checks required, force pushes blocked."),
    "NM-GH-002": ("Pull requests need no approving review", "high", "CICD-SEC-1",
                  "Require at least one approving review on the default branch (two for critical applications)."),
    "NM-GH-003": ("A pull request's author can approve their own change", "medium", "CICD-SEC-1",
                  "Require approval of the most recent push by someone other than the person who pushed it."),
    "NM-GH-004": ("Required status checks do not include the security gate", "high", "CICD-SEC-1",
                  "Add the RAT Flea DevSec check to the required status checks so a failing scan blocks the merge."),
    "NM-GH-005": ("Administrators can bypass the branch rules", "medium", "CICD-SEC-1",
                  "Do not let administrators or bots bypass the ruleset; use the audited emergency path instead."),
    "NM-GH-006": ("Production environment has no required reviewers", "high", "CICD-SEC-1",
                  "Add required reviewers (not the deploying person) to the production environment so a deployment waits for approval."),
    "NM-GH-007": ("Production environment can be deployed from any branch", "high", "CICD-SEC-1",
                  "Restrict the production environment to the protected default branch or release tags."),
    "NM-GH-008": ("Default workflow token can write", "medium", "CICD-SEC-5",
                  "Set the default workflow permissions to read-only and grant write per job."),
    "NM-GH-009": ("Workflows may approve pull requests", "medium", "CICD-SEC-5",
                  "Turn off 'Allow GitHub Actions to create and approve pull requests'."),
    "NM-GH-010": ("Any action from any source is allowed", "medium", "CICD-SEC-3",
                  "Allow only actions from your organisation and a reviewed list, and require full commit SHA pinning."),
    "NM-GH-011": ("Self-hosted runners are shared by public or all repositories", "high", "CICD-SEC-7",
                  "Put runners in a runner group limited to the selected private repositories that need them."),
    "NM-GH-012": ("Secret scanning push protection is off", "medium", "CICD-SEC-6",
                  "Enable secret scanning and push protection for the repository."),
    "NM-GH-013": ("Pull requests from forks run workflows without approval", "medium", "CICD-SEC-4",
                  "Require approval for workflow runs from all outside collaborators."),
}
PROD_WORDS = ("prod", "production", "live")


def _f(rid, repo, evidence=""):
    t, sev, cat, fix = RULES[rid]
    return {"engine": "cicd", "rule_id": rid, "title": t, "severity": sev, "category": "ci-cd", "file": f"github:{repo}/settings",
            "line": None, "repo": repo, "owasp_cicd": cat, "remediation": fix, "evidence": evidence[:300], "source_tool": "github-settings"}


def _rules_of(s: dict) -> list[dict]:
    return [r for r in (s.get("rules") or s.get("rulesets_rules") or []) if isinstance(r, dict)]


def assess(s: dict, repo: str = "") -> list[dict]:
    """Findings for one repository's settings. A missing section means "not collected", never a finding."""
    out = []
    repo = repo or str(s.get("repo") or "repo")
    rules = _rules_of(s)
    types = {r.get("type") for r in rules}
    legacy = s.get("branch_protection") if isinstance(s.get("branch_protection"), dict) else None
    if "rules" in s or "rulesets_rules" in s or "branch_protection" in s:
        if not rules and not legacy:
            out.append(_f("NM-GH-001", repo, "no ruleset and no classic protection on the default branch"))
        else:
            pr = next((r for r in rules if r.get("type") == "pull_request"), None)
            pp = (pr or {}).get("parameters") or {}
            lp = (legacy or {}).get("required_pull_request_reviews") or {}
            approvals = pp.get("required_approving_review_count") if pr else lp.get("required_approving_review_count")
            if not (pr or lp) or not (approvals or 0) >= 1:
                out.append(_f("NM-GH-002", repo, f"required approvals: {approvals or 0}"))
            elif not (pp.get("require_last_push_approval") or lp.get("require_last_push_approval")):
                out.append(_f("NM-GH-003", repo, "approval of the latest push by another person is not required"))
            sc = next((r for r in rules if r.get("type") == "required_status_checks"), None)
            ctxs = [str(c.get("context") or c) for c in ((sc or {}).get("parameters") or {}).get("required_status_checks") or []]
            ctxs += [str(c) for c in ((legacy or {}).get("required_status_checks") or {}).get("contexts") or []]
            if not any("myelin" in c.lower() or "rat flea" in c.lower() or "devsec" in c.lower() for c in ctxs):
                out.append(_f("NM-GH-004", repo, "required checks: " + (", ".join(ctxs) or "none")))
            if "non_fast_forward" not in types and legacy and (legacy.get("allow_force_pushes") or {}).get("enabled"):
                out.append(_f("NM-GH-005", repo, "force pushes are allowed"))
    if s.get("bypass_actors") or (legacy or {}).get("enforce_admins", {}).get("enabled") is False:
        out.append(_f("NM-GH-005", repo, "bypass actors: " + ", ".join(str(b.get("actor_type") or b) for b in (s.get("bypass_actors") or [])) or "admins not enforced"))
    for env in s.get("environments") or []:
        name = str(env.get("name") or "")
        if not any(w in name.lower() for w in PROD_WORDS):
            continue
        prot = env.get("protection_rules") or []
        reviewers = [p for p in prot if p.get("type") == "required_reviewers" and (p.get("reviewers") or [])]
        if not reviewers:
            out.append(_f("NM-GH-006", repo, f"environment {name}"))
        pol = env.get("deployment_branch_policy")
        if not pol or not (pol.get("protected_branches") or pol.get("custom_branch_policies")):
            out.append(_f("NM-GH-007", repo, f"environment {name}"))
    wp = s.get("workflow_permissions") or {}
    if wp.get("default_workflow_permissions") == "write":
        out.append(_f("NM-GH-008", repo, "default_workflow_permissions: write"))
    if wp.get("can_approve_pull_request_reviews"):
        out.append(_f("NM-GH-009", repo, "can_approve_pull_request_reviews: true"))
    ap = s.get("actions_permissions") or {}
    if ap and ap.get("enabled", True) and ap.get("allowed_actions") == "all":
        out.append(_f("NM-GH-010", repo, "allowed_actions: all"))
    elif ap and ap.get("allowed_actions") == "selected" and not ap.get("sha_pinning_required"):
        pass
    for g in s.get("runner_groups") or []:
        if g.get("visibility") == "all" or g.get("allows_public_repositories"):
            out.append(_f("NM-GH-011", repo, f"runner group {g.get('name')}: visibility {g.get('visibility')}, public repos {bool(g.get('allows_public_repositories'))}"))
    sa = ((s.get("security_and_analysis") or {}).get("secret_scanning_push_protection") or {}).get("status")
    if "security_and_analysis" in s and sa != "enabled":
        out.append(_f("NM-GH-012", repo, f"push protection: {sa or 'off'}"))
    fk = s.get("fork_pr_approval") or {}
    if fk and fk.get("approval_policy") in ("first_time_contributors_new_to_github", "first_time_contributors"):
        out.append(_f("NM-GH-013", repo, f"approval policy: {fk.get('approval_policy')}"))
    return out


def collect(repo: str, token: str, api: str = "https://api.github.com", fetch=None) -> dict:
    """Read the settings from the GitHub REST API. Needs a token that can read repository administration; anything the
    token may not read is simply left out, and its checks are skipped."""
    def get(path):
        if fetch:
            return fetch(path)
        req = urllib.request.Request(api + path, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                                          "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read() or b"null")
        except Exception:
            return None
    owner = repo.split("/")[0]
    meta = get(f"/repos/{repo}") or {}
    branch = meta.get("default_branch") or "main"
    s = {"repo": repo}
    rules = get(f"/repos/{repo}/rules/branches/{branch}")
    if rules is not None:
        s["rules"] = rules
    bp = get(f"/repos/{repo}/branches/{branch}/protection")
    if isinstance(bp, dict):
        s["branch_protection"] = bp
    rs = get(f"/repos/{repo}/rulesets?includes_parents=true")
    if isinstance(rs, list):
        bypass = []
        for r in rs:
            d = get(f"/repos/{repo}/rulesets/{r.get('id')}") if r.get("id") else None
            bypass += (d or {}).get("bypass_actors") or []
        s["bypass_actors"] = bypass
    envs = get(f"/repos/{repo}/environments")
    if isinstance(envs, dict):
        s["environments"] = envs.get("environments") or []
        for e in s["environments"]:
            e.setdefault("deployment_branch_policy", e.get("deployment_branch_policy"))
    for key, path in (("workflow_permissions", f"/repos/{repo}/actions/permissions/workflow"),
                      ("actions_permissions", f"/repos/{repo}/actions/permissions"),
                      ("fork_pr_approval", f"/repos/{repo}/actions/permissions/fork-pr-contributor-approval")):
        v = get(path)
        if isinstance(v, dict):
            s[key] = v
    rg = get(f"/orgs/{owner}/actions/runner-groups")
    if isinstance(rg, dict):
        s["runner_groups"] = rg.get("runner_groups") or []
    if isinstance(meta.get("security_and_analysis"), dict):
        s["security_and_analysis"] = meta["security_and_analysis"]
    return s

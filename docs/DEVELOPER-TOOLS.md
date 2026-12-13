---
description: "Developer security tools: pre-commit hook, VS Code extension, MCP server for AI coding assistants, automated fix pull requests and pull-request comments."
---

# Developer tools: pre-commit hook, MCP server, AutoFix and air-gapped intelligence

RAT Flea DevSec Product designed and developed by Sudheer Kumar · <https://github.com/sudheerkumard/nervve-devsecops>

## Pre-commit hook

`myelin precommit` scans exactly what is about to be committed (the staged version of each file) with the secrets,
code, configuration, pipeline, supply-chain and AI-agent engines, and exits 1 when the policy blocks.

```bash
# plain git hook
printf '#!/bin/sh\nexec myelin precommit\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit

# or with the pre-commit framework (.pre-commit-config.yaml)
repos:
  - repo: <your RAT Flea DevSec repository or mirror>
    rev: v1.5.0
    hooks:
      - id: nerve-myelin
```

Options: `--policy FILE`, `--fail-on warn`, or pass file names to check specific files.

## Editor extension (VS Code)

`integrations/vscode` shows the open findings for the repository you have open in the Problems panel, on the file and line
they refer to, with the CVE and fixed version. Findings that run in your cluster are marked, and those reachable from
outside say so. It needs only the server URL and an API key (kept in the editor's secret store). Details and packaging:
`integrations/vscode/README.md`.

## MCP server for AI coding assistants

`myelin mcp` runs a Model Context Protocol server on stdio. Tools:

| Tool | What it does |
|---|---|
| `scan_path` | Scan a folder and return the highest-priority findings |
| `scan_snippet` | Check a code or configuration snippet (with its intended file name) before it is written |
| `check_package` | Known malicious release or look-alike of a popular npm / PyPI package |
| `explain_rule` | What a RAT Flea DevSec rule detects and how to fix it |
| `gate` | Pass / warn / block for a folder under the default or a given policy |

The server only reads folders under `MYELIN_MCP_ROOTS` (default: the working directory), works offline and never sends
code anywhere. Example registration (Claude Code, Cursor and VS Code use the same shape):

```json
{ "mcpServers": { "nerve-myelin": { "command": "myelin", "args": ["mcp"], "env": { "MYELIN_MCP_ROOTS": "/path/to/projects" } } } }
```

## AutoFix pull requests

`POST /api/findings/{id}/autofix` returns the fix computed from the repository's own file at the scanned commit (unified
diff), or guidance when no safe mechanical change exists. Rules with automatic fixes:

| Area | Fix |
|---|---|
| Dependencies (requirements.txt, package.json, pom.xml, go.mod) | Bump to the fixed version; lockfile findings edit the manifest (regenerate the lockfile in the branch) |
| NM-CICD-001 | Pin the action to the commit SHA of its tag (resolved through the GitHub API) |
| NM-CICD-004 | Add `permissions: contents: read` |
| NM-CICD-015 / 018 / 021 | `--ignore-scripts`; remove insecure workflow commands; `npm publish --provenance` |
| NM-SAST-004 / 005 / 006 / 008 / 013 / 016 / 029 | Restore TLS verification, SHA-256, `yaml.safe_load`, remove debug mode, `mkstemp`, explicit CORS origins, Go TLS verification (changes that can alter behaviour are marked for review) |
| NM-SUP-008 | Add `min-release-age=3` to `.npmrc` |

`POST /api/findings/{id}/autofix/pull-request` opens the pull request (GitHub), merge request (GitLab) or pull request
(Azure DevOps) for a repository connected under Repositories. The repository token needs write access to contents and
pull requests (GitHub fine-grained: Contents and Pull requests read/write; GitLab: `api`; Azure DevOps: Code read &
write). The finding closes when a re-scan no longer reports it.

## Live secret validation (opt-in)

Set `MYELIN_VALIDATE_SECRETS=1` to confirm detected GitHub, Slack, Stripe, OpenAI, Anthropic and Hugging Face credentials
with a read-only identity call to the issuing provider. Only then is a secret marked **live**. Never runs in offline mode.

## Air-gapped vulnerability intelligence

```bash
# on a connected host
myelin advisories download ./osv-exports --ecosystems PyPI,npm,Maven,Go
# carry the folder in, then on the offline site
export MYELIN_OFFLINE=1 MYELIN_OSV_EXPORT_DIR=/data/osv-exports
myelin scan .
```

Every component is matched locally against the full OSV records (explicit versions and ECOSYSTEM / SEMVER ranges),
including malicious-package (MAL-) records.

## Kubernetes admission decisions

Apply `deploy/k8s/kyverno-myelin-admission.yaml`, then forward Kyverno's policy reports to the platform:

```bash
kubectl get policyreports -A -o json | jq '{reports: .items, cluster: "aks-prod"}' \
  | curl -sS -X POST -H "X-API-Key: $MYELIN_API_KEY" -H "Content-Type: application/json" \
         --data @- https://<console>/api/v1/admission/reports
```

Allowed and blocked deployments then appear under **Artifact integrity**.


## Fix all in one pull request

Each repository has a **Fix all** button (Repositories page), or call `POST /api/v1/autofix/bulk`. The platform computes
every safe mechanical fix for the repository's open findings (dependency upgrades, pipeline pinning and least privilege,
known-safe API replacements, Dockerfile non-root user, Kubernetes and Compose privileged mode), applies them one after
another so two fixes to one file both land, shows the combined diff, and on approval opens one pull request or merge request
(GitHub, GitLab, Azure DevOps). Findings with no safe change are listed in the pull request description rather than patched
by guesswork. Fixes that can change behaviour are marked for review. Each pull request and each finding it covers is written
to the audit trail.

## What is running: the runtime signal

Send the cluster's workload list (names, namespaces, images and labels only) with `scripts/runtime/collect.py`, from a
scheduled job. Findings in repositories whose image runs there are marked **Running**; if a Service of type LoadBalancer or
NodePort, or an Ingress, routes traffic to the workload they are marked **Exploitable here** when they are also known to be
exploited, likely to be, or rated critical or high. A running, exposed workload also counts as internet-facing in the CISA
SSVC decision. An inventory older than seven days stops counting. Images are matched to repositories by image name, or by the
`rat-flea/repo` label on the workload.

## Pull request comments and team fix rates

`GET /api/v1/repos/{repo}/pr-comment` returns Markdown for a pull request: the open findings worth acting on, a one-click suggested
change where a single line changes, and a reachability badge. A CI step or the provider's API posts it; the product does not post
it for you. **Team fix rates** (`GET /api/v1/fix-rates`) shows how quickly each team closes findings. See
[Regulation packs, agents and the test planner](REGULATION-AND-AGENTS.md).

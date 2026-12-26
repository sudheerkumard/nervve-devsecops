---
description: "Release gates and approvals for CI/CD: stop a release on unscanned code, missing engines or new policy violations, enforced in pipelines, GitOps and Kubernetes admission."
---

# Release gates and approvals

RAT Flea DevSec decides whether a build may be promoted to each stage of your delivery pipeline, by default **QA** and
then **production**. A build is a repository and an exact commit. Every decision is recorded in the audit log.

## What each stage checks

| Check | QA (default) | Production (default) |
|---|---|---|
| Promoted to the previous stage first | — | QA |
| Security scan of this exact commit | required | required |
| Required security checks completed | SAST, SCA, secrets, IaC | SAST, SCA, secrets, IaC, CI/CD, supply chain |
| Security policy decision | pass or warn | pass |
| Open findings | no critical | no critical or high |
| Automated tests (quality gate) | all pass, results ≤ 7 days old | all pass, results ≤ 7 days old |
| Code coverage | ≥ 60 % | ≥ 70 % |
| Live application / API test (DAST, with authorised active attack checks) | optional | of the QA deployment of this build, ≤ 7 days, no critical or high |
| Penetration test | optional | passed, ≤ 365 days, no critical or high open |
| Approvals | 1 (security lead, policy approver or admin) | 2 different people, with MFA |

Approvals never come from the person who requested the promotion, each person approves once, and approvals expire
(7 days for QA, 3 for production). An approval is only possible while every automated check passes. The stage gate
runs every check again at deployment time, so a critical finding found after approval still blocks the release.

Change the rules in **Releases & approvals** or with `PUT /api/v1/releases/stages` (tenant administrators). Stages can
be added (for example `staging` between QA and production) and any check can be made stricter, relaxed or switched off.

## In the pipeline

```bash
myelin quality --repo shop --junit "**/TEST-*.xml" --coverage "**/jacoco.xml"   # after the tests
myelin scan . --server "$MYELIN_SERVER" --fail-on block                         # security scans of the commit
myelin promote --repo shop --stage qa --wait 3600                               # QA gate: exit 0 = deploy
# … deploy to QA …
myelin dast --target "$QA_URL" --name shop-qa --crawl --active --authorized --server "$MYELIN_SERVER"
myelin promote --repo shop --stage production --dast-target shop-qa --wait 86400
# … deploy to production …
```

`myelin promote` prints every check, waits for approvals when `--wait` is given, then passes through the stage gate,
which records the deployment. It exits 1 on anything else, including when the platform cannot be reached.

Complete pipelines: `ci-templates/release/github-actions.yml`, `gitlab-ci.yml` and `azure-pipelines.yml`. The CI
system's own environment approvals (GitHub environments, GitLab protected environments, Azure DevOps environments) can
be kept on top.

## Hotfix route

For production incidents a stage can allow an expedited route. Enable it per stage (`hotfix.enabled`) and set its
approvals, for example one senior reviewer with MFA. **No check is skipped**: the scan of the commit, the policy, tests,
coverage, the live test of QA and the penetration test are all still required; only the approvals are replaced.

```bash
myelin promote --repo shop --stage production --hotfix --hotfix-reason "INC0012345" --wait 7200
```

A hotfix needs a reason (the incident or emergency change number), is marked HOTFIX in the console and the audit log,
and is counted separately in the DORA metrics.

## Post-deploy verification and rollback target

Verify the deployment before calling it done. `myelin deployed` can probe your health endpoints itself and watch them
for a window; a failing probe turns the outcome into `failure` and the command exits 3:

```bash
myelin deployed --repo shop --stage production --environment prod-azure --artifact shop:2.5.0 \
  --probe https://shop.example.com/health --expect-status 200 --watch-seconds 120 --interval 10 --max-failures 2
# or report checks your own tooling ran:  --health-check smoke=pass --health-check db=fail
```

When a deployment fails, find the version to go back to. `myelin last-good` returns the latest successful, healthy
deployment of the stage, skipping the commit that just failed:

```bash
myelin last-good --repo shop --stage production --exclude "$GITHUB_SHA" --format artifact   # json | commit | artifact
myelin deployed --repo shop --stage production --outcome rolled_back --rolled-back-to "$LAST_GOOD_COMMIT"
```

It warns when the gate would now block that version (for example a new known-exploited finding), so the rollback is a
decision, not a reflex. API: `GET /api/v1/releases/last-good`. Rolled-back and failed deployments feed change failure
rate and time to restore.

## Build artifacts that are not container images

Container images are signed and verified with cosign. For everything else you ship (zip packages, NuGet packages,
DACPACs, MSI and installer files, JARs) register the exact file the pipeline built, then check it again just before it
is deployed:

```bash
# after the build: SHA-256 (and, when you sign, the signature) recorded for the commit
myelin artifact register --repo shop --file dist/shop.zip --file out/Shop.1.2.0.nupkg --file out/Shop.dacpac \
  --version 1.2.0 --sign cosign --identity "github.com/acme/shop/.github/workflows/.*"
# in the deploy job, on the machine or runner that will deploy it (exit 1 blocks):
myelin artifact verify --repo shop --file dist/shop.zip --require-signed
```

`--sign cosign` signs the file keyless with the pipeline's identity and verifies it straight away. If you sign with
another tool, run it first and pass `--verify-signature nuget` (`dotnet nuget verify`), `authenticode`
(`Get-AuthenticodeSignature`, or `osslsigncode` off Windows), `jarsigner` or `gpg`; the result is recorded only when the
tool itself says the signature is valid. `verify` fails when the file was never registered for the commit, or when its
SHA-256 differs from what the pipeline built (a swapped or tampered file).

A stage can require this: set `artifacts.required` (and `artifacts.require_signature`) in the stage definition, and
the promotion waits until every file registered for the commit is signed. API: `POST /api/v1/releases/artifacts`,
`GET /api/v1/releases/artifacts?repo=&commit=`, `POST /api/v1/releases/artifacts/verify`.

## Release manifest: approvals are bound to what ships

A release is more than one file: an application package, a database migration, infrastructure code. After the build, seal them together:

```
myelin manifest create --repo shop --version 2.4.1 --item "dist/*.zip=application" --item "out/*.dacpac=database" --item "infra/*.bicep=infrastructure" --image shop-web@sha256:<digest>
```

The manifest lists every item with its role and SHA-256 and has one **hash**. Items the pipeline registered with `myelin artifact register` must match their registration, so a file changed after the build cannot be sealed. A different set for the same commit replaces the manifest (the earlier one stays as history).

- **Approvals are bound** to the manifest hash, the change window and the targets. If any of them changes after someone approved, that approval no longer counts and the promotion goes back to awaiting approval. A reviewer cannot approve a release that changed since the page was evaluated.
- **Change window.** Set `window.required` on a stage and give `--window-start` and `--window-end` (UTC, at most `window.max_hours`) when promoting. The window must still be open to approve, and the gate refuses to deploy outside it. A hotfix is not held to the window.
- **Targets.** `--target prod-azure --target prod-onprem` records where the release goes; the change request names them.
- **At deploy time**, run `myelin manifest verify` with the files you are about to deploy: it blocks a changed file, a file that is not part of the release and a missing file, and prints the hash. Pass it to `myelin promote --manifest-hash` or the gate, which blocks if the manifest was replaced after approval.
- **Change requests** list the manifest items and hash. If the release changes while a change request is open, a new change request is raised and a decision on the old one is refused. A signed CAB callback is accepted once, and a repeated decision changes nothing.

Make it mandatory with `"manifest": {"required": true}` on the stage.

## Application classification (G0)

Before a release is judged, say what the application is worth: `myelin classify --repo shop --criticality critical --data restricted --owner "Payments team" --threat-model-url https://wiki/shop-tm --threat-model-reviewed 2026-11-20 --threat-model-reviewer a.khan`. One current record is kept per repository (earlier ones are history). Set `"classification": {"required": true, "threat_model_for": ["high", "critical"], "max_age_days": 365}` on a stage and the gate fails when the application is not classified, has no accountable owner, or (for the criticalities listed) has no threat-model review newer than the limit.

## Several targets, one change request

When a release goes to more than one target (`--target prod-azure --target prod-onprem`), each `myelin deployed --environment <target>` is tracked. The rollout is **complete** only when every declared target succeeded; one failed or rolled-back target makes it **partial** or **failed**, names the target that needs recovery, and keeps the change request open. Per-platform deployment jobs that report this way are in `ci-templates/release/targets/` (App Service slot swap, IIS node by node with drain, Service Fabric monitored upgrade, database migration with a backup point).

## Drift and unauthorised changes

`myelin observe --repo shop --environment prod-iis --stage production --dir /inetpub/shop` reports what is actually running (commit, listed items, or a hash of the folder). It is compared with the last successful deployment to that target: **in sync**; **drift** (a deployment that was not reported, or files changed by hand since); **unauthorised** (something is running that never passed the gate); **unknown** (nothing recorded). `GET /api/v1/releases/drift` lists them. Run it on a schedule from the host or the pipeline; `--fail-on-drift` makes the job fail. Enterprise sends an alert when a problem is first seen.

## Break-glass (emergency) release

`myelin emergency --repo shop --commit <sha> --stage production --incident INC0012345 --reason "payment outage; rollback is not possible" --hours 2` lets one commit go to one stage **without its approvals, change window or classification** for at most four hours. It does not waive the security scan, policy decision, signatures or manifest. The grant, its use and its expiry are audited; Enterprise alerts when it is granted and used; and it needs a review within three days by someone other than the person who granted it (`POST /api/v1/releases/emergency/{id}/review`). Open and overdue reviews are in `GET /api/v1/releases/emergency`. Granting needs the release-approver permission.

## GitHub settings that decide whether the gate can be bypassed

`myelin github-posture --repo org/shop` (with `GITHUB_TOKEN` able to read repository administration, or `--settings saved.json`) checks the default-branch ruleset (approvals, last-push approval, required security check, bypass actors), production environment reviewers and branch policy, the default workflow token, whether workflows may approve pull requests, allowed actions, runner groups open to all or public repositories, push protection and fork approval. Anything the token cannot read is skipped, not reported. `--fail-on high` (default) fails the job.

## Approval by the change advisory board (CAB)

A stage's approvals have a mode: `people` (default: named roles approve in RAT Flea DevSec), `change` (the change
request's CAB decision in your ITSM is the approval) or `both`. The CAB modes need the Enterprise change-control
integration, which raises the change request with the evidence and receives the CAB decision.

## Change-management automation

Four controls automate the change process end to end. All are configured per stage or per organisation and keep the
full audit trail; none weakens the security evidence.

- **Change-freeze / blackout calendar.** Organisation-wide windows block promotions while in effect — a fixed date
  range (year-end) or a weekly recurrence (weekends). A hotfix bypasses the freeze and a break-glass release waives
  it, so incident response is never stopped. Set it with `myelin freeze --set windows.json` (`GET`/`PUT
  /api/v1/releases/freeze`).
- **Pre-approved standard changes.** A catalogue of templates (matched by repository and stage, with an open-finding
  ceiling). A promotion that matches one, and whose every automated check is green, is approved **without the CAB** —
  the ITIL standard change — removing the CAB bottleneck for routine, low-risk releases while keeping the same evidence
  bar. Set it with `myelin standard-change --set catalogue.json`.
- **Reversible database changes.** When a stage requires it, every schema change in a build must carry a registered,
  tested rollback (down) migration, or the gate blocks. Register them with `myelin db-register` and revert with
  `myelin db-rollback` (down-migrations in reverse apply order; contract before expand).
- **Executable deploy and rollback.** `myelin apply` runs the real deploy command declared per environment in
  `.myelin/deploy.yaml` (Helm, Azure slot swap, kubectl, or any command), verifies health, and auto-rolls-back to the
  platform's last-good version on failure; `myelin rollback` restores it on demand. See `ci-templates/cd/deploy.example.yaml`.
- **Progressive delivery.** A stage's `rollout` block defines canary steps (traffic weight + pause) and metric
  analysis; `myelin canary` shifts traffic step by step, checks each step's metrics (Prometheus) against thresholds,
  and auto-aborts and rolls back on a bad metric — failing closed if a metric cannot be read.

## Deployment outcomes and DORA metrics

After the post-deploy checks, report the outcome:

```bash
myelin deployed --repo shop --stage production --environment prod-azure --outcome success   # or failure / rolled_back
```

From these records **Releases & approvals** shows DORA's four keys for production over the last 30 days: deployment
frequency, lead time for changes (first pipeline run of the commit to its successful deployment), change failure rate
(failures and rollbacks) and time to restore (a failed deployment to the next successful one), each with its DORA
performance band. `GET /api/v1/releases/dora?days=30&stage=production` returns the same.

## Code-quality gate

Upload your code-quality server's quality gate status with the test results and require it per stage
(`quality.require_sonar`):

```bash
curl -s -u "$SONAR_TOKEN:" "$SONAR_URL/api/qualitygates/project_status?projectKey=shop&analysisId=$ANALYSIS" > sonar-gate.json
myelin quality --repo shop --junit "**/TEST-*.xml" --coverage "**/coverage.cobertura.xml" --sonar-status sonar-gate.json
```

The code-quality server's security issues and hotspots (`api/issues/search?types=VULNERABILITY`, `api/hotspots/search`)
can be imported as findings with `myelin import`, like Burp Suite's XML issue export.

## Penetration tests

Record each test, manual or automated, with `myelin pentest` or `POST /api/v1/releases/pentests`: tester, scope,
result, open findings by severity after retest, and the report's SHA-256 (the report itself stays in your document
system). Recording needs the security-lead role. Import the test's findings (SARIF, or Burp Suite's XML issue export)
with `myelin import` to track them with everything else.

## API

| Method | Path | Who |
|---|---|---|
| GET / PUT | `/api/v1/releases/stages` | everyone / tenant admin |
| POST | `/api/v1/releases/quality` | CI (integration key) |
| POST | `/api/v1/releases/pentests` | security lead |
| POST | `/api/v1/releases/promotions` | developer, CI, security lead |
| POST | `/api/v1/releases/promotions/{id}/evaluate` | developer, CI, security lead |
| POST | `/api/v1/releases/promotions/{id}/review` | security lead, policy approver, admin |
| GET | `/api/v1/releases/gate?repo=&commit=&stage=` | CI |
| POST | `/api/v1/releases/deployments` | CI |
| GET | `/api/v1/releases/deployments`, `/api/v1/releases/dora` | everyone |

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

## Penetration tests

Record each test, manual or automated, with `myelin pentest` or `POST /api/v1/releases/pentests`: tester, scope,
result, open findings by severity after retest, and the report's SHA-256 (the report itself stays in your document
system). Recording needs the security-lead role. Import the test's findings as SARIF (`myelin import`) to track them
with everything else.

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

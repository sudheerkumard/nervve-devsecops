# Change control (Enterprise edition)

Production deployments in GitHub Actions wait for the RAT Flea DevSec release gate, change requests with the build's
evidence are raised in your ITSM, and the change advisory board's (CAB) decision is the production approval. It
replaces a custom "gate service" (a GitHub App and a function in front of the ITSM) that teams otherwise build and
maintain themselves.

Capability `change_control`: Enterprise and Sovereign plans or licence, off by default, set up by a tenant
administrator under **Enterprise → Change control** or `PUT /api/v1/enterprise/change-control`.

## How a release flows

1. A deploy job targets a protected environment, for example `prod-azure`. GitHub sends a *deployment protection rule*
   request to RAT Flea DevSec and the job waits.
2. The environment is mapped to a stage (`prod-azure → production`). RAT Flea DevSec requests the promotion of this
   repository and commit and runs every check of the stage: the scan of the commit, the policy, open findings, tests
   and coverage (and the code-quality gate if required), the live test of QA and the penetration test.
3. If a check fails, the job is rejected at once with the reasons (or held until fixed, if you prefer).
4. When every check passes and the stage is approved by the change process, a **change request** is raised with the
   build, the evidence, the back-out plan and a link to the audit trail. Hotfixes raise an emergency change.
5. The ITSM reports the **CAB decision** to the signed webhook. An approval releases the GitHub job (every check runs
   again at that moment); a rejection rejects it.
6. The deployment's outcome (GitHub deployment status, or `myelin deployed`) updates the change request and closes it
   after success; failures and rollbacks are noted on it. The outcomes feed the DORA metrics.

Stages approved by people only (the default) work the same way: the job is released when the approvers have approved
in the console.

## Set up GitHub

1. In your GitHub organisation create a GitHub App: repository permissions **Deployments: read and write** and
   **Actions: read**; subscribe to **Deployment protection rule** and **Deployment status**; webhook URL as shown on the
   Change control page (`https://<server>/api/v1/hooks/github/<tenant id>`), with a webhook secret.
2. Install the App on the repositories, then under each environment (`qa`, `prod-azure`, `prod-onprem`) → *Deployment
   protection rules* enable it.
3. In RAT Flea DevSec enter the App ID, the private key (.pem) and the webhook secret (kept in the vault), map the
   environments to stages, and say whether your scans name repositories `shop` or `org/shop`.

GitHub Enterprise Server: set the API address (`https://github.example.com/api/v3`).

## Set up the ITSM

**ServiceNow.** Address `https://<instance>.service-now.com`, credential `user:password` (an integration user with
the change-management role) or `Bearer <token>`. Change requests are created with the Change Management API
(`/api/sn_chg_rest/change/normal`, or `emergency` for hotfixes) with assignment group, description (the evidence),
justification, implementation, back-out and test plans, and correlation ID. Updates add work notes; closure sets the
close code and notes (and a state, if you configure one).

**myRequest.** Choose provider `myrequest`. The default paths are `POST /api/requests` to create and `PATCH /api/requests/{id}` to update. Change them in the settings if your myRequest API uses other paths. Confirm the create, update and read field names before the first change request.

**Other ITSM.** RAT Flea DevSec sends `POST <address><create path>` with this JSON and reads
the change's ID, number and link from the response (field names configurable):

```json
{"source": "rat-flea-devsec", "promotion_id": "…", "title": "Deploy shop 4f1c2e9 to Production",
 "description": "…evidence…", "repo": "shop", "commit": "…", "stage": "production", "hotfix": false,
 "checks": [{"label": "Security policy decision", "status": "pass", "detail": "pass · 0 blocking"}],
 "backout_plan": "…", "evidence_url": "https://<server>/#releases"}
```

Updates go to `<address><update path>` with `{id}` replaced: `{"event": "success|failure|rolled_back", "close": true|false, "text": "…"}`.

**CAB decision webhook.** When the CAB decides, the ITSM calls `POST https://<server>/api/v1/hooks/change/<tenant id>`:

```json
{"change_id": "CHG0040001", "decision": "approved", "approver": "cab.chair@example.com", "note": "approved in CAB"}
```

`change_id` may be the change's ID or number; `decision` is `approved` or `rejected` (ServiceNow-style `approval` /
`state` values are accepted too). Authenticate with an HMAC signature (recommended):
`X-RatFlea-Timestamp: <unix seconds>` and `X-RatFlea-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`
with the webhook secret; requests older than five minutes are refused. ITSM tools that cannot sign can use
`Authorization: Bearer <webhook secret>` instead (select it in the settings).

## Release stages

Set the production stage's approvals to `change` (the CAB decides) or `both` (named approvers and the CAB), and
optionally enable the hotfix route with `"approvals": {"mode": "change"}` so that hotfixes go to the emergency CAB.
On-premises ITSM addresses need `MYELIN_ITSM_ALLOW_PRIVATE=1` on the platform.

## Security

- Webhooks are verified (GitHub's `X-Hub-Signature-256`; HMAC or a shared secret for the ITSM) before anything is read.
- The App's private key, the webhook secrets and the ITSM credential are kept in the vault, never in settings, logs or
  responses.
- Unmapped environments and deployments without a commit are rejected (fail closed). Held deployments are re-checked
  every five minutes and rejected after 29 days, before GitHub's own limit.
- The person who requested a promotion cannot be its CAB approver. Every request, decision, change request and GitHub
  answer is in the audit trail.

# RAT Flea DevSec — Connectors

*NM-ARC-001 · Enterprise Architecture & Deployment Pack · Version 1.2 · 18 December 2026 · Customer confidential*

## 6. Connector framework and least privilege

Connectors pull posture data from the customer's platforms into tenant findings and evidence. Every connector is read-only, uses short-lived credentials, and holds no secret in the RAT Flea database.

**Connector sync** ([PNG](diagrams/08-connector-sync.png))

```mermaid
sequenceDiagram
  autonumber
  actor A as Tenant admin
  participant M as RAT Flea API
  participant V as Customer vault
  participant X as Provider API
  participant DB as PostgreSQL (RLS)
  A->>M: POST /api/v1/connectors (credential_ref)
  M->>M: ref must be azkv:// awssm:// vault:// and contain the tenant id
  A->>M: POST /api/v1/connectors/{id}/sync
  M->>V: resolve credential at use time (cached ≤ 5 min)
  M->>X: exchange for short-lived read-only token
  M->>X: GET posture (no write calls)
  M->>DB: findings per repo/asset under tenant context
  M->>DB: evidence object + audit event
  M-->>A: findings, assets, evidence counts
```

| Connector | Identity | Permissions granted | Collected |
|---|---|---|---|
| GitHub | GitHub App installed on selected repositories; installation token (1 h) requested with explicit read permissions | Metadata, Contents, Actions, Administration, Code scanning alerts: read. Template: config/connectors/github-app-manifest.json | Workflow posture (CI/CD rules incl. unprotected default branch), pipeline definitions as evidence |
| Azure | Workload identity federation (preferred) or service principal | Custom role 'RAT Flea DevSec Reader' with read actions only. Template: config/connectors/azure-role-definition.json | Defender for Cloud assessments, ACR (admin user, public access), AKS (local accounts, Azure Policy) |
| AWS | IAM role assumed with sts:AssumeRole and a mandatory ExternalId; 15-minute session | ecr Describe/List and securityhub:GetFindings only. Templates: config/connectors/aws-iam-policy.json, aws-trust-policy.json | ECR scan-on-push and tag mutability, Security Hub findings |
| Wiz | Wiz service account with read access to issues and vulnerability findings; OAuth client credentials, short-lived token | Read-only GraphQL queries: `issuesV2` and `vulnerabilityFindings` | Open Wiz issues (cloud posture or runtime) and vulnerability findings with CVE, package, fixed version, KEV flag and asset |

### 6.1 Credential references

- Connector rows store a reference such as vault://secret/myelin/tenants/<tenant-id>/github, never a secret value.
- References must use a vault scheme (azkv, awssm, vault) and include the tenant id. env:// and file:// references, which would expose platform secrets, are rejected for connectors.
- All provider endpoints must be HTTPS. The GitHub connector issues GET requests only. The Wiz connector sends read-only GraphQL queries.

### 6.2 Wiz connector

Add a Wiz connector under **Integrations → Connectors**:

- `api_url`: your tenant GraphQL endpoint, for example `https://api.us1.app.wiz.io/graphql`.
- Secret JSON: `{"client_id": "...", "client_secret": "..."}` from a Wiz service account.
- Optional: `token_url` (default `https://auth.app.wiz.io/oauth/token`), `audience` (default `wiz-api`), `page_size`, `max_pages`.

The connector imports open issues and vulnerability findings. It does not change Wiz data. If your Wiz tenant uses different GraphQL fields, use the JSON import path in `docs/SCANNER-IMPORT-AND-VEX.md` instead.

### 6.3 Audit forwarding to Azure Monitor and SIEM

The audit trail can be forwarded to Azure Monitor Logs (DCR), Splunk HEC or a generic HTTPS webhook. See `docs/enterprise/SIEM.md`. This is separate from connectors: connectors pull posture data in; SIEM forwarding sends audit events out.

### 6.4 Adding connectors

A connector is a class that declares its configuration fields and implements test() and sync() returning findings, assets and evidence. Registered connectors appear in /api/v1/connectors/types. Planned connectors follow the same least-privilege pattern (GitLab, Azure DevOps, Jira, ServiceNow, Google Cloud).

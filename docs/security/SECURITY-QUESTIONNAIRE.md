# Security questionnaire: prepared answers

RAT Flea DevSec Product designed and developed by Sudheer Kumar.

Answers to the questions most vendor-risk teams ask, written from what the product and its release pipeline actually do.
Each answer names where to verify it. This is a self-assessment: it is not an audit report, and the status of independent
attestations is stated plainly in the last section.

## 1. Deployment and data

| Question | Answer |
|---|---|
| Where does customer data live? | In the customer's own installation (self-hosted, dedicated or air-gapped). The platform makes no call home; licence keys are verified offline. |
| What data is stored? | Findings, SBOMs, scan metadata, evidence, audit events, user and role records. Source code is analysed in the scan and is not stored by default; secrets in findings are redacted. |
| Is data encrypted? | In transit with TLS (ingress and database connections). At rest through the customer's database and storage encryption. Evidence manifests are signed. Connector credentials live in the customer's vault, never in the database. |
| Is the data separated between tenants? | Yes. PostgreSQL row-level security (forced, under a role that cannot bypass it) with a fail-closed tenant function; verified by 14 database-level isolation tests plus API tests (`docs/enterprise/MULTI-TENANCY.md`). |
| Backup and restore? | Documented, scripted and tested: a round-trip restore with checksum, row-level-security and audit-chain verification (`docs/enterprise/OPERATIONS.md` §8.5). |
| Data retention and deletion? | Configurable per plan and per tenant; deletion on request under the Data Processing Addendum (`docs/legal/DATA-PROCESSING-ADDENDUM.md`). |

## 2. Identity and access

| Question | Answer |
|---|---|
| How do users sign in? | OIDC with PKCE through the customer's identity provider (Entra ID, Okta, others); MFA claims are enforced; sessions use HttpOnly `__Host-` cookies with CSRF protection. |
| Provisioning and leavers? | SCIM 2.0: a person deactivated in the identity provider is refused at their next request and their sessions and personal tokens are revoked at once (`docs/enterprise/SCIM.md`). |
| Role-based access? | Yes; every route checks a permission; unknown roles grant nothing; API keys cannot hold tenant-admin rights. |
| Privileged actions and audit? | Every decision is recorded with identity, action and time in a hash-chained audit trail that can be verified through an endpoint. |
| Tokens and secrets? | Keys and sessions are stored hashed; secrets are resolved from a vault at use; logs are redacted. |

## 3. Application security and supply chain

| Question | Answer |
|---|---|
| Is the product scanned? | Yes. Every build runs unit and isolation tests against PostgreSQL, the product's own scan with a policy gate, `pip-audit`, gitleaks, Trivy (fixable critical or high findings fail the build), hadolint and Helm validation. |
| Dependency and build integrity? | CI actions pinned to commit SHAs; BuildKit provenance; CycloneDX SBOM per release; keyless cosign signature and SBOM attestation on every image. |
| Container hardening? | Multi-stage build, non-root user (10001), read-only root filesystem, all capabilities dropped, seccomp default, no package manager in the runtime. |
| Vulnerability disclosure? | `SECURITY.md`: private reporting, acknowledgement in 3 business days, assessment in 7, fixes for critical and high issues typically within 30 days, safe harbour for good-faith research. |
| Threat model? | STRIDE model with mitigations and the tests that verify them (`docs/enterprise/THREAT-MODEL.md`). |

## 4. Operations and support

| Question | Answer |
|---|---|
| Support and severity targets? | Defined severity levels and response targets (`docs/legal/SUPPORT-AND-SERVICE-LEVELS.md`). |
| Change and release management? | Versioned releases with a changelog; upgrades and rollback documented; releases are signed. |
| Monitoring? | Health, metrics and alerting guidance for the platform; Prometheus metrics, including licence state. |
| Business continuity? | Backup and restore procedure; Kubernetes deployment with pod disruption budgets and horizontal scaling. |
| Subprocessors? | None for self-hosted deployments. For a hosted deployment the list is attached to the Order Form. |

## 5. Independent assurance: where we stand

- **Penetration test and SOC 2 / ISO 27001 reports:** ask us for the current status and the date of the next assessment;
  the product is built and documented to the controls above so that an audit can verify them rather than create them.
- **What you can verify today without trusting us:** the source is open (AGPL-3.0 for the Community edition), the release
  images and SBOMs are signed and can be checked with `cosign`, and the benchmark results in `docs/ACCURACY.md` can be
  reproduced with the script in `scripts/benchmark/`.

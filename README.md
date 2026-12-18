<div align="center">
  <img src="docs/assets/banner.png" alt="RAT Flea DevSec — a RAT Flea Cyber product" width="100%">
</div>

<div align="center">

**Secure the code, the pipeline that builds it, and the artifact that ships.**

DevSecOps and cloud-native application protection platform by [RAT Flea Cyber](https://ratfleacyber.com). Seventeen engines from code to cloud to runtime write into one finding schema, one risk score and one policy.

[![CI](https://github.com/sudheerkumard/nervve-devsecops/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sudheerkumard/nervve-devsecops/actions/workflows/ci.yml)
[![Documentation](https://github.com/sudheerkumard/nervve-devsecops/actions/workflows/pages.yml/badge.svg?branch=main)](https://devsec.ratfleacyber.com/)
[![Product family](https://img.shields.io/badge/RAT_FLEA_CYBER-DEVSEC-0b5fa5?style=for-the-badge&labelColor=0c1218)](https://ratfleacyber.com)
[![Release](https://img.shields.io/badge/RELEASE-v1.10.0-0b5fa5?style=for-the-badge&labelColor=0c1218)](CHANGELOG.md)
[![Licence](https://img.shields.io/badge/LICENSE-AGPL--3.0-0b5fa5?style=for-the-badge&labelColor=0c1218)](LICENSE)
[![Security policy](https://img.shields.io/badge/SECURITY-POLICY-0b5fa5?style=for-the-badge&labelColor=0c1218)](SECURITY.md)

[![Python](https://img.shields.io/badge/Python-3.10%2B-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=fastapi&logoColor=white)](backend/app)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=postgresql&logoColor=white)](docker-compose.enterprise.yml)
[![Docker](https://img.shields.io/badge/Docker-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=docker&logoColor=white)](Dockerfile)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=kubernetes&logoColor=white)](deploy/helm/myelin)
[![Helm](https://img.shields.io/badge/Helm-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=helm&logoColor=white)](deploy/helm/myelin)

[Overview](#overview) · [Screens](#screens) · [Engines](#engines) · [Architecture](#architecture) · [Quick start](#quick-start) · [Deployment](#deployment) · [Security model](#security-model) · [Documentation](#documentation)

</div>

---

## Overview

**RAT Flea DevSec** is a DevSecOps and cloud-native application protection platform. It runs on your own machine or air-gapped, and source code is not uploaded. One policy is enforced from the developer's laptop through the pull request and pipeline gate to Kubernetes admission.

| Principle | How the platform enforces it |
| --- | --- |
| **One finding schema** | Every engine writes into the same finding record. Deduplication and correlation work across code, pipeline, cloud and runtime. |
| **Exploitability-based risk** | The RAT Flea Risk Score combines CVSS, EPSS, CISA KEV, reachability, internet exposure and attack paths. |
| **One policy, every gate** | The same YAML or OPA/Rego policy drives the pre-commit hook, pull request check, pipeline gate, image check and admission control. |
| **Evidence stays visible** | Imported VEX and CSAF statements stay visible and never close a finding by themselves. |
| **Runs air-gapped** | Offline advisory pack, local AI assistant and no calls to external services. |

📖 **Documentation:** <https://devsec.ratfleacyber.com/>

## Screens

<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/overview.webp" alt="Executive overview"><br><sub><b>Executive overview</b> · risk posture across repositories, pipelines and artifacts</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/findings.webp" alt="Findings"><br><sub><b>Findings</b> · one prioritized queue from code to runtime, ranked by exploitability</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/pipelines.webp" alt="Pipelines and posture"><br><sub><b>Pipelines &amp; posture</b> · OWASP Top 10 CI/CD risks and gated pipeline runs</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/attack-path-drawer.webp" alt="Attack path"><br><sub><b>Attack path</b> · exposure, weakness, identity and data store linked to the repository</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/cloud.webp" alt="Cloud posture"><br><sub><b>Cloud posture</b> · Azure, AWS and Google Cloud against CIS foundations benchmarks</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/runtime.webp" alt="Runtime protection"><br><sub><b>Runtime protection</b> · Falco and Tetragon detections mapped to MITRE ATT&amp;CK</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/compliance.webp" alt="Compliance"><br><sub><b>Compliance</b> · continuous control evidence mapped from findings</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/policies.webp" alt="Policy as code"><br><sub><b>Policy as code</b> · one policy across developer, pull request, pipeline, image and admission</sub></td>
  </tr>
</table>

## Engines

| Engine | What it covers |
| --- | --- |
| **SCA + reachability** | Open-source dependencies across npm, PyPI, Maven, Go, Rust, PHP, Ruby, Gradle, .NET, Hex, Dart and CocoaPods; OSV, PyPI, Trivy and Grype intelligence; EPSS, CISA KEV and import-graph reachability |
| **SAST** | First-party code: injection, deserialisation, TLS, JWT, crypto |
| **Secrets** | Code, history and pipeline definitions, with high-confidence and live-credential flags |
| **IaC** | Terraform, Bicep/ARM, Kubernetes, Helm, Dockerfile |
| **Container** | Image OS and language packages (Trivy) |
| **Pipeline posture** | GitHub Actions, GitLab CI, Azure Pipelines, Jenkins, Bitbucket, mapped to the OWASP Top 10 CI/CD risks |
| **Licences** | Copyleft and deny-list policy |
| **DAST / API** | Running web apps and APIs: read-only checks, crawler, multi-user authorisation tests, authorised active checks |
| **AI-BOM** | Models, prompts, agents and MCP tools (OWASP LLM Top 10) |
| **Provenance** | Sigstore signing, SLSA provenance, SBOM attestation, admission verification |
| **Cloud posture (CSPM)** | Azure, AWS and Google Cloud configuration against the CIS foundations benchmarks |
| **Kubernetes posture (KSPM)** | Pod Security Standards, RBAC, exposure, network isolation, node versions |
| **Identities (CIEM)** | Effective privilege across Azure, AWS, Google Cloud and Kubernetes |
| **Runtime (CWPP)** | Falco and Tetragon detections grouped per workload and mapped to MITRE ATT&CK |
| **Attack paths** | Internet exposure + exploitable weakness + privileged identity or data store, linked back to the repository |

Around the engines: a web console, VEX and CSAF triage, AutoFix pull requests, policy as code (YAML or OPA/Rego), compliance mapping (OWASP, PCI DSS, ISO 27001, NIST SSDF, SOC 2, EU CRA), ticketing, a pre-commit hook, an MCP server for AI coding assistants, and an offline AI assistant.

## What is new in 1.10

- **Trust and proof.** A [trust center](docs/TRUST-CENTER.md), `security.txt` and a [verify-a-release guide](docs/security/VERIFY-A-RELEASE.md).
- **First result in minutes.** `myelin quickstart` scans a folder, writes an HTML report and prints the time it took; every scan records what it did and did not examine.
- **Regulation packs.** EU CRA Article 14 notification drafts (never submitted) and an Indian regulation page (CERT-In SBOM guidelines, RBI, SEBI CSCRF, DPDP).
- **Agent governance.** `myelin mcp-guard scan | pin | verify` checks MCP tool descriptions for hidden instructions and reports tools that change after approval.
- **Developers.** Pull request comments with a suggested change and reachability badge, per-team fix rates, a VS Code extension, and a live-API test planner for a person to run.
- **Better SBOMs.** Lockfile checksums and supplier names where known.

See [Regulation packs, agents and the test planner](docs/REGULATION-AND-AGENTS.md) and [Editions](docs/EDITIONS.md).

## Architecture

```mermaid
flowchart LR
    Dev["Developer laptop<br/>pre-commit · MCP server"] --> CLI["myelin CLI<br/>scan · gate · attest"]
    PR["Pull request<br/>SARIF · AutoFix"] --> CLI
    CI["CI/CD pipeline<br/>GitHub · GitLab · Azure · Jenkins"] --> CLI
    CLI --> Engine["Scan engine<br/>17 engines · normalisers · risk score"]
    Engine --> API["FastAPI API<br/>findings · policy · compliance"]
    API --> DB[("PostgreSQL<br/>row-level security")]
    API --> Console["Web console"]
    API --> Gate["Release gate<br/>policy as code"]
    Gate --> K8s["Kubernetes admission<br/>signature + provenance"]
    Cloud["Cloud · Kubernetes · runtime<br/>read-only collectors"] --> API
```

Full diagrams, data flow and the data model: [Architecture](docs/getting-started/architecture.md) and [Data flow](docs/getting-started/data-flow.md).

## Tech stack

| Layer | Technology |
| --- | --- |
| **Scan engine and CLI** | Python 3.10+, `myelin` command, Opengrep, Trivy, Gitleaks, Checkov, Bandit |
| **Backend** | Python, FastAPI, PostgreSQL with row-level security, Alembic migrations |
| **Console** | Single-page web console built from `console/console.template.html` |
| **Identity** | Built-in email + password sign-in with optional TOTP MFA, or OIDC (Keycloak, Entra ID, Okta, Auth0, Ping, Google), MFA with step-up, six-role RBAC |
| **Deployment** | Docker Compose, Helm chart, Kubernetes manifests, Keycloak |
| **CI** | GitHub Actions: tests with real PostgreSQL, self-scan, supply-chain gates, hardened image build, SBOM, keyless signing and provenance |

## Quick start

### Demo in 60 seconds

```bash
git clone https://github.com/sudheerkumard/nervve-devsecops.git && cd nervve-devsecops

./demo/start-demo.sh                 # macOS / Linux  → http://localhost:8080   (Windows: demo\start-demo.ps1)
docker compose up --build            # or Docker       → http://localhost:8080
open demo/offline/RAT-Flea-DevSec-Demo-Console.html   # or no server: embedded demo snapshot
```

With the API running, **Live scan** runs the real engine against `demo/vulnerable-app`. The demo tenant "Orion Financial Group" is fictional; its findings use real public CVEs.

### Scan your own code (CLI and pipeline gate)

```bash
pip install .                          # provides the `myelin` command (Python 3.10+)
myelin scan . --sarif out.sarif --sbom sbom.cdx.json --json out.json
echo $?                                # 0 pass · 1 blocked by policy · 2 error
myelin scan . --policy policies/myelin-policy.yaml --fail-on block
myelin scan --image myregistry/app@sha256:…          # needs trivy (bundled in Dockerfile.cli)
myelin dast --target https://api.example.com --openapi spec.json   # only APIs you are authorised to test
myelin attest --image myregistry/app@sha256:… --sbom sbom.cdx.json   # cosign keyless sign + SBOM attestation
```

The platform and CLI images bundle Opengrep (with RAT Flea's own data-flow rule pack), Trivy, Gitleaks, Checkov and Bandit, and run them alongside the built-in engines, normalising their output and removing duplicates. Each scan records which areas it actually examined; reports list only those (see [How scanning works](docs/concepts/scanning.md)). Ready-made pipeline templates are in [`ci-templates/`](ci-templates/).

Apply supplier VEX or CSAF statements to a saved scan. An exact vulnerability ID and package URL are required, and imported `not_affected` evidence stays visible and never closes a finding by itself:

```bash
myelin vex --results out.json --document supplier-vex.json --output assessed.json
myelin gate --results assessed.json
```

## Deployment

```bash
# Single host: PostgreSQL + Keycloak (MFA) + migrations + API + TLS
scripts/ops/gen-secrets.sh > config/backend/enterprise.env
docker compose -f docker-compose.enterprise.yml --env-file config/backend/enterprise.env up -d

# Windows laptop (Docker Desktop): one script; add organisations with scripts\windows\new-tenant.ps1
powershell -ExecutionPolicy Bypass -File scripts\windows\start-enterprise.ps1     # guide: docs/ENTERPRISE-WINDOWS.md

# Kubernetes
helm upgrade --install myelin deploy/helm/myelin -f config/deploy/values-customer.example.yaml
```

**First installation?** Read [First-time setup and common issues](docs/getting-started/first-time-setup.md): corporate networks that inspect HTTPS, creating organisations and linking users.

The console **Users & access** page (Enterprise) lets a workspace administrator invite local users, change roles,
disable or enable accounts, resend invitations, send password reset links and require MFA in the workspace. See
[identity](docs/enterprise/IDENTITY.md).

Built-in email + password sign-in (create a workspace on the sign-in page, optional TOTP MFA) or OIDC sign-in (Keycloak, Entra ID, Okta, Auth0, Ping, Google), MFA with step-up, six-role RBAC, PostgreSQL row-level security for multi-tenancy, read-only cloud connectors and a hash-chained audit log are all included. No licence key is needed. See [identity](docs/enterprise/IDENTITY.md), [multi-tenancy](docs/enterprise/MULTI-TENANCY.md), [connectors](docs/enterprise/CONNECTORS.md) and [operations](docs/enterprise/OPERATIONS.md).

## Repository layout

```
engine/myelin_engine/   scan engine and the `myelin` CLI (orchestrator, scoring, policy, engines, normalisers)
backend/app/           FastAPI API: findings, pipelines, supply chain, compliance, policy, connectors, scans
console/               single-page console (console.template.html → index.html via scripts/build_console.py)
ci-templates/          GitHub Actions, GitLab CI, Azure Pipelines, Jenkinsfile, Bitbucket, CD templates
policies/              myelin-policy.yaml and its OPA/Rego equivalent
deploy/                Helm chart, Keycloak, Compose and Kubernetes manifests
config/                every setting, with examples (see config/README.md)
demo/                  start/stop scripts, offline console and an intentionally vulnerable repository
docs/                  documentation site sources (mkdocs.yml; build with scripts/build_docs.py)
```

Code identifiers keep their old names so existing pipelines and configuration keep working. New names work as
aliases: the CLI runs as `ratflea` or `myelin`, and settings check `RATFLEA_*` first and fall back to `MYELIN_*`.
See [brand and compatibility](docs/BRAND.md).

## Security model

- Source code is not uploaded. Scans run in your runner or on your machine.
- Cloud and Kubernetes collectors are read-only.
- PostgreSQL row-level security isolates tenants; every tenant-owned query filters by tenant.
- Six-role RBAC, MFA with step-up and a hash-chained audit log.
- Imported VEX and CSAF statements never close a finding by themselves.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Tests

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
python -m pytest -q backend/tests engine/tests          # PostgreSQL tests skip without a database
MYELIN_TEST_PG="host=localhost port=5432 user=postgres password=..." python -m pytest -q backend/tests engine/tests
```

## Documentation

| Document | Contents |
| --- | --- |
| [Documentation site](https://devsec.ratfleacyber.com/) | Full guides, reference and decision records. |
| [Quick start](docs/getting-started/quick-start.md) | First scan, first gate and first report. |
| [CI integration](docs/CI-INTEGRATION.md) | Add RAT Flea DevSec to your pipeline. |
| [Policy governance](docs/POLICY-GOVERNANCE.md) | Policy as code and enforcement points. |
| [Cloud security](docs/CLOUD-SECURITY.md) | Cloud, Kubernetes, identities and runtime. |
| [Trust center](docs/TRUST-CENTER.md) | Security posture, verification and disclosure. |
| [Editions](docs/EDITIONS.md) | Community and enterprise editions. |
| [Commercial](docs/COMMERCIAL.md) | Licensing, support, service levels and how to get a quote. |
| [Comparison](docs/COMPARISON.md) | Value beside wiring open-source scanners yourself, with honest proof limits. |
| [Brand and compatibility](docs/BRAND.md) | New `ratflea` names beside the older `myelin` names. |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md); pull requests need the [Contributor Licence Agreement](CLA.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

RAT Flea DevSec Community edition is licensed under the GNU Affero General Public License v3.0 only ([LICENSE](LICENSE)). If you run a modified version as a network service, the AGPL requires you to offer its source to the users of that service. Commercial licences (for use without AGPL obligations), support and customisation are available from the author through <https://github.com/sudheerkumard/nervve-devsecops>; see [Commercial](docs/COMMERCIAL.md) for editions, support levels and contact-for-quote (no public price list). Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); see [NOTICE.md](NOTICE.md) for names and trademarks.

---

<div align="center">

**RAT Flea DevSec** · Part of the **RAT Flea Cyber** product family · [ratfleacyber.com](https://ratfleacyber.com)

![RAT Flea Cyber](https://img.shields.io/badge/RAT_FLEA_CYBER-PRODUCT_FAMILY-0b5fa5?style=flat-square&labelColor=0c1218)

© 2026 Sudheer Kumar · RAT Flea DevSec Community edition, licensed under the GNU AGPL-3.0.

</div>

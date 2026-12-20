<div align="center">

**Secure the code, the pipeline that builds it, and the artifact that ships.**

RAT Flea DevSec is a DevSecOps and cloud-native application protection platform by [RAT Flea Cyber](https://ratfleacyber.com). Seventeen engines, from code to cloud to runtime, write into one finding schema, one exploitability-based risk score and one policy gate — enforced from the developer's laptop through the pull request and pipeline to Kubernetes admission.

[![CI](https://github.com/sudheerkumard/nervve-devsecops/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sudheerkumard/nervve-devsecops/actions/workflows/ci.yml)
[![Product family](https://img.shields.io/badge/RAT_FLEA_CYBER-DEVSEC-0b5fa5?style=for-the-badge&labelColor=0c1218)](https://ratfleacyber.com)
[![Docs](https://img.shields.io/badge/DOCS-devsec.ratfleacyber.com-0b5fa5?style=for-the-badge&labelColor=0c1218)](https://devsec.ratfleacyber.com)
[![Licence](https://img.shields.io/badge/LICENSE-AGPL--3.0-0b5fa5?style=for-the-badge&labelColor=0c1218)](LICENSE)
[![Security policy](https://img.shields.io/badge/SECURITY-POLICY-0b5fa5?style=for-the-badge&labelColor=0c1218)](SECURITY.md)

[![Python](https://img.shields.io/badge/Python-3.10%2B-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=python&logoColor=white)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=fastapi&logoColor=white)](backend/app/main.py)
[![Docker](https://img.shields.io/badge/Docker-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=docker&logoColor=white)](docker-compose.yml)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=kubernetes&logoColor=white)](deploy/helm)

[Overview](#overview) · [Screens](#screens) · [Coverage](#coverage) · [Quick start](#quick-start) · [Scan your own code](#scan-your-own-code) · [Documentation](#documentation)

</div>

---

## Overview

**RAT Flea DevSec** is the **Community edition**, free and open source under the [GNU AGPL-3.0](LICENSE). It runs on your own machine or air-gapped, and source code is not uploaded.

![RAT Flea DevSec console — overview](docs/assets/screenshots/overview.webp)

> Free and open source under the [GNU AGPL-3.0](LICENSE). © 2026 Sudheer Kumar.
> RAT Flea DevSec product designed and developed by Sudheer Kumar.

**What it covers:** SAST, SCA and SBOM (CycloneDX, SPDX), secrets scanning, infrastructure as code, container and Kubernetes security, DAST and API testing, CI/CD pipeline security, software supply-chain attack detection, cloud security posture, and AI and MCP security.

**Full documentation:** [devsec.ratfleacyber.com](https://devsec.ratfleacyber.com)

## Coverage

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
- **First result in minutes.** `myelin quickscan` scans a folder, writes an HTML report and prints the time it took; every scan records what it did and did not examine.
- **Regulation packs.** EU CRA Article 14 notification drafts (never submitted) and an Indian regulation page (CERT-In SBOM guidelines, RBI, SEBI CSCRF, DPDP).
- **Agent governance.** `myelin mcp-guard scan | pin | verify` checks MCP tool descriptions for hidden instructions and reports tools that change after approval.
- **Developers.** Pull request comments with a suggested change and reachability badge, per-team fix rates, a VS Code extension, and a live-API test planner for a person to run.
- **Better SBOMs.** Lockfile checksums and supplier names where known.

See [Regulation packs, agents and the test planner](docs/REGULATION-AND-AGENTS.md) and [Editions](docs/EDITIONS.md).

## Quick start (demo in 60 seconds)

```bash
git clone https://github.com/sudheerkumard/nervve-devsecops.git && cd nervve-devsecops

./demo/start-demo.sh                     # macOS / Linux  → http://localhost:8080   (Windows: demo\start-demo.ps1)
docker compose up --build            # or Docker       → http://localhost:8080
open demo/offline/RAT-Flea-DevSec-Demo-Console.html   # or no server: embedded demo snapshot
```

With the API running, **Live scan** runs the real engine against `demo/vulnerable-app`. The demo tenant "Orion Financial Group" is fictional; its findings use real public CVEs.

## Scan your own code

```bash
pip install .                              # provides the `myelin` command (Python 3.10+)
myelin scan . --sarif out.sarif --sbom sbom.cdx.json --json out.json
echo $?                                    # 0 pass · 1 blocked by policy · 2 error
myelin scan . --policy policies/myelin-policy.yaml --fail-on block
myelin scan --image myregistry/app@sha256:…          # needs trivy (bundled in Dockerfile.cli)
myelin dast --target https://api.example.com --openapi spec.json    # only APIs you are authorised to test
myelin attest --image myregistry/app@sha256:… --sbom sbom.cdx.json   # cosign keyless sign + SBOM attestation
```

The platform and CLI images bundle OpenGrep (with RAT Flea's own data-flow rule pack), Trivy, Gitleaks, Checkov and Bandit, and run them alongside the built-in engines, normalising their output and removing duplicates. Each scan records which areas it actually examined; reports list only those (see `docs/concepts/scanning.md`). Ready-made pipeline templates are in [`ci-templates/`](ci-templates/).

Apply supplier VEX or CSAF statements to a saved scan. An exact vulnerability ID and package URL are required, and imported `not_affected` evidence stays visible and never closes a finding by itself:

```bash
myelin vex --results out.json --document supplier-vex.json --output assessed.json
myelin gate --results assessed.json
```

## Run the platform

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

OIDC sign-in (Keycloak, Entra ID, Okta, Auth0, Ping, Google), MFA with step-up, six-role RBAC, PostgreSQL row-level security for multi-tenancy, read-only cloud connectors and a hash-chained audit log are all included. No licence key is needed. See [identity](docs/enterprise/IDENTITY.md), [multi-tenancy](docs/enterprise/MULTI-TENANCY.md), [connectors](docs/enterprise/CONNECTORS.md) and [operations](docs/enterprise/OPERATIONS.md).

## Repository layout

```
engine/myelin_engine/   scan engine and the `myelin` CLI (orchestrator, scoring, policy, engines, normalisers)
backend/app/            FastAPI API: findings, pipelines, supply chain, compliance, policy, connectors, scans
console/                single-page console (console.template.html → index.html via scripts/build_console.py)
ci-templates/           GitHub Actions, GitLab CI, Azure Pipelines, Jenkinsfile, Bitbucket, CD templates
policies/               myelin-policy.yaml and its OPA/Rego equivalent
deploy/                 Helm chart, Keycloak, Compose and Kubernetes manifests
config/                 every setting, with examples (see config/README.md)
demo/                   start/stop scripts, offline console and an intentionally vulnerable repository
docs/                   documentation site sources (mkdocs.yml; build with scripts/build_docs.py)
```

Code identifiers (the `myelin` command, `myelin_engine`, `MYELIN_*` settings) keep their original names so existing pipelines and configuration keep working.

## Tests

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
python -m pytest -q backend/tests engine/tests           # PostgreSQL tests skip without a database
MYELIN_TEST_PG="host=localhost port=5432 user=postgres password=..." python -m pytest -q backend/tests engine/tests
```

## Documentation

| Document | Contents |
| --- | --- |
| [Documentation site](https://devsec.ratfleacyber.com) | Full guides, architecture, API, CLI and settings |
| [Trust center](docs/TRUST-CENTER.md) | What leaves your network and how to verify a release |
| [Editions](docs/EDITIONS.md) | Community and Enterprise editions |
| [Contributing](CONTRIBUTING.md) | How to contribute; pull requests need the [Contributor Licence Agreement](CLA.md) |
| [Security policy](SECURITY.md) | Private vulnerability reporting |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md); pull requests need the [Contributor Licence Agreement](CLA.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

RAT Flea DevSec Community edition is licensed under the GNU Affero General Public License v3.0 only ([LICENSE](LICENSE)). If you run a modified version as a network service, the AGPL requires you to offer its source to the users of that service. Commercial licences (for use without AGPL obligations), support and customisation are available from the author through <https://github.com/sudheerkumard/nervve-devsecops>. Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); see [NOTICE.md](NOTICE.md) for names and trademarks.

## RAT Flea Cyber product family

This project is one part of the RAT Flea Cyber family. Use the other products with it.

| Product | What it does | Repository |
| --- | --- | --- |
| **RAT Flea Cortex** | OT, IIoT and IoT SIEM + SOAR. Detects and responds safely near live processes. | [ratflea-cortex](https://github.com/sudheerkumard/ratflea-cortex) |
| **RAT Flea DevSec** | DevSecOps and cloud-native application protection. 17 engines, from code to runtime. | [nervve-devsecops](https://github.com/sudheerkumard/nervve-devsecops) |
| **RAT Flea PenTest** | Authorised penetration testing. Scope-gated testing, evidence-based validation and reports. | [Rat-Flea-PenTest](https://github.com/sudheerkumard/Rat-Flea-PenTest) |
| **All products** | Product hub, profile and contact. | [sudheerkumard](https://github.com/sudheerkumard/sudheerkumard) |

**How the family connects:** DevSec finds risk in code and cloud. PenTest proves the risk with evidence. Cortex detects and responds in OT, IIoT and IoT. Each product shares one asset inventory and one risk score.

---

<div align="center">

**RAT Flea DevSec** · Part of the **RAT Flea Cyber** product family · [ratfleacyber.com](https://ratfleacyber.com) · [devsec.ratfleacyber.com](https://devsec.ratfleacyber.com)

![RAT Flea Cyber](https://img.shields.io/badge/RAT_FLEA_CYBER-PRODUCT_FAMILY-0b5fa5?style=flat-square&labelColor=0c1218)

© 2026 Sudheer Kumar · RAT Flea DevSec Community edition, licensed under the AGPL-3.0.

</div>

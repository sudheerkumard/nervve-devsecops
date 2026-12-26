<div align="center">
  <img src="docs/assets/screenshots/overview.webp" alt="RAT Flea DevSec — a RAT Flea Cyber product" width="100%">
</div>

<div align="center">

**DevSecOps and cloud-native application protection by [RAT Flea Cyber](https://ratfleacyber.com).**

One finding schema, one exploitability-based risk score and one policy — enforced from the developer's laptop through the pull request and pipeline gate to Kubernetes admission. Runs on your own machine or air-gapped; source code is not uploaded.

[![CI](https://github.com/sudheerkumard/nervve-devsecops/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sudheerkumard/nervve-devsecops/actions/workflows/ci.yml)
[![Product family](https://img.shields.io/badge/RAT_FLEA_CYBER-DEVSEC-0b5fa5?style=for-the-badge&labelColor=0c1218)](https://ratfleacyber.com)
[![Release](https://img.shields.io/badge/RELEASE-v1.10.0-0b5fa5?style=for-the-badge&labelColor=0c1218)](https://devsec.ratfleacyber.com/)
[![License](https://img.shields.io/badge/LICENSE-AGPL--3.0-0b5fa5?style=for-the-badge&labelColor=0c1218)](LICENSE)
[![Security policy](https://img.shields.io/badge/SECURITY-POLICY-0b5fa5?style=for-the-badge&labelColor=0c1218)](SECURITY.md)

[![Python](https://img.shields.io/badge/Python-3.10%2B-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=python&logoColor=white)](backend/requirements.txt)
[![FastAPI](https://img.shields.io/badge/FastAPI-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=fastapi&logoColor=white)](backend/requirements.txt)
[![Docker](https://img.shields.io/badge/Docker-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=docker&logoColor=white)](docker-compose.yml)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=kubernetes&logoColor=white)](deploy/helm)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-0b5fa5?style=for-the-badge&labelColor=0c1218&logo=postgresql&logoColor=white)](docker-compose.enterprise.yml)

[Overview](#overview) · [Screens](#screens) · [Engines](#engines) · [Quick start](#quick-start) · [Run the platform](#run-the-platform) · [Security model](#security-model) · [Documentation](#documentation)

</div>

> Free and open source under the [GNU AGPL-3.0](LICENSE). © 2026 Sudheer Kumar.
> RAT Flea DevSec designed and developed by RAT Flea Cyber.

📖 **Documentation:** <https://devsec.ratfleacyber.com/> · **[Console user guide](docs/CONSOLE-GUIDE.md)** — navigation, scanning, reports, cloud/runtime and governance.

---

## Fast local deployment (Windows / Docker Desktop)

See the first result without a full build. The lightweight demo needs no sign-in and no large download:

```powershell
docker compose -f docker-compose.yml up -d        # demo console → http://localhost:8080
```

For a real instance with accounts and the full engine set, use the light-core or enterprise stack (below). First time on Windows, read **[first-time setup and common issues](docs/getting-started/first-time-setup.md)** — corporate networks that inspect HTTPS, the platform image, and port 8080.

## Overview

**RAT Flea DevSec** is a DevSecOps and cloud-native application protection platform. Seventeen engines from code to cloud to runtime write into one finding schema, one exploitability-based risk score (the RAT Flea Risk Score) and one policy, enforced from the developer's laptop through the pull request and pipeline gate to Kubernetes admission.

| Principle | How the platform enforces it |
| --- | --- |
| **One policy, every stage** | A versioned YAML (or OPA/Rego) policy decides what warns and what blocks — the same rules in the IDE, the pull request and the deploy gate. Exceptions are scoped, dated and need independent approval. |
| **Proof at the gate** | `myelin gate` asks about the exact commit being shipped. An unscanned commit is blocked — it fails closed — and `--require` makes a green gate mean complete coverage, not a check that silently skipped. |
| **Evidence-based findings** | Each finding carries its location, traced data flow and reachability, with a verdict that reaches `Confirmed` only when proven. |
| **Your code stays yours** | Runs on your own machine or fully air-gapped; source code is not uploaded. |
| **Verifiable audit** | Multi-tenant isolation with PostgreSQL row-level security, and a hash-chained audit log. |

The interface follows the RAT Flea Cyber product family style from [ratfleacyber.com](https://ratfleacyber.com): dark operations chrome, grey HMI panels, a blue flow accent and amber alarms. RAT Flea DevSec shares one asset inventory and one risk score with its sister products, **RAT Flea PenTest** and **RAT Flea Cortex**.

## Screens

<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/overview.webp" alt="Overview dashboard"><br><sub><b>Overview</b> · posture, risk and recent activity</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/findings.webp" alt="Findings"><br><sub><b>Findings</b> · evidence, reachability and verdict</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/pipelines.webp" alt="Pipelines"><br><sub><b>Pipelines</b> · CI/CD posture and the release gate</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/cnapp.webp" alt="Cloud-native protection"><br><sub><b>CNAPP</b> · cloud posture, identities and attack paths</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/kubernetes.webp" alt="Kubernetes posture"><br><sub><b>Kubernetes</b> · posture, RBAC and admission</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/compliance.webp" alt="Compliance"><br><sub><b>Compliance</b> · OWASP, PCI DSS, ISO 27001, NIST SSDF, EU CRA</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/policies.webp" alt="Policies"><br><sub><b>Policy as code</b> · one policy, versioned and approved</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/attack-path-drawer.webp" alt="Attack path"><br><sub><b>Attack paths</b> · exposure to exploit to impact</sub></td>
  </tr>
</table>

## Engines

| Engine | What it covers |
|---|---|
| **SCA + reachability** | Open-source dependencies across npm, PyPI, Maven, Go, Rust, PHP, Ruby, Gradle, .NET, Hex, Dart and CocoaPods; OSV, PyPI and Trivy intelligence; EPSS, CISA KEV and import-graph reachability |
| **SAST** | First-party code: injection, deserialisation, TLS, JWT, crypto |
| **Secrets** | Code, history and pipeline definitions, with high-confidence and live-credential flags |
| **IaC** | Terraform, Bicep/ARM, Kubernetes, Helm, Dockerfile |
| **Container** | Image OS and language packages |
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

Around the engines: a web console, a grounded STRIDE threat model, release gates with full change-management automation (change-freeze calendar, pre-approved standard changes, canary rollout with metric auto-abort, executable deploy/rollback), VEX and CSAF triage, AutoFix pull requests, policy as code (YAML or OPA/Rego), compliance mapping (OWASP, PCI DSS, ISO 27001, NIST SSDF, SOC 2, EU CRA), ticketing, a pre-commit hook, an MCP server for AI coding assistants, and an offline AI assistant that runs on a local open-source model.

## What is new in 1.10

- **Trust and proof.** A [trust center](docs/TRUST-CENTER.md), `security.txt` and a [verify-a-release guide](docs/security/VERIFY-A-RELEASE.md).
- **First result in minutes.** `myelin quickstart` scans a folder, writes an HTML report and prints the time it took; every scan records what it did and did not examine.
- **Regulation packs.** EU CRA Article 14 notification drafts (never submitted) and an Indian regulation page (CERT-In SBOM guidelines, RBI, SEBI CSCRF, DPDP).
- **Agent governance.** `myelin mcp-guard scan | pin | verify` checks MCP tool descriptions for hidden instructions and reports tools that change after approval.
- **Developers.** Pull request comments with a suggested change and reachability badge, per-team fix rates, a VS Code extension, and a live-API test planner for a person to run.
- **Better SBOMs.** Lockfile checksums and supplier names where known.
- **Grounded threat model.** `myelin threat-model` builds a STRIDE threat model from the scan itself — components, data flows and threats that each cite real evidence — with a console view (heat-map + diagram) and an MCP tool. Optional model enrichment runs on a local open-source model (Ollama / vLLM / LM Studio), and ungrounded suggestions are dropped. See [Threat model](docs/THREAT-MODEL.md).
- **Change-management automation.** A change-freeze calendar, pre-approved standard changes (skip the CAB for low-risk, matching releases), reversible database migrations as a gate, an executable deployer (`myelin apply` / `rollback`) and canary rollout with metric-based auto-abort. See [Release gates](docs/RELEASE-GATES.md).
- **Cloud security graph.** One typed graph over the estate — internet, accounts, workloads, identities, data stores, repositories and the weaknesses on them — with toxic-combination detection, blast radius and internet-to-data exposure, in a console page.
- **Entry-point-aware reachability.** For a function-reachable dependency finding, a first-party call-path from an application entry point to the vulnerable call site — raising confidence and showing exposure.
- **SOC 2 / ISO 27001 readiness.** A control-by-control readiness self-assessment (met / partial / gap / platform / attestation) with the evidence held. See [SOC 2 / ISO 27001 readiness](docs/COMPLIANCE-READINESS.md).

See [Regulation packs, agents and the test planner](docs/REGULATION-AND-AGENTS.md) and [Editions](docs/EDITIONS.md).

## Editions

| Edition | License | What you get |
| --- | --- | --- |
| **Community** | AGPL-3.0 (open source) | The full engine set, web console, policy as code, the CI/CD gate, SBOM and VEX, AutoFix pull requests, the multi-tenant platform and the audit chain. No licence key needed. |
| **Enterprise** | Commercial | Everything in Community plus enterprise overlays — user provisioning (SCIM), release-change and drift alerting, and advanced reporting — with support and customisation. |

Details in [docs/EDITIONS.md](docs/EDITIONS.md).

## Architecture

```mermaid
flowchart LR
    Dev["Developer<br/>laptop · IDE · pre-commit"] --> Scan["myelin scan<br/>SAST · SCA · secrets · IaC"]
    Scan --> PR["Pull request<br/>SARIF + AutoFix PR"]
    PR --> API["RAT Flea DevSec platform<br/>FastAPI API"]
    API --> DB[("PostgreSQL<br/>row-level security")]
    API --> Policy["Policy as code<br/>YAML / OPA Rego"]
    API -->|"myelin gate (exact commit)"| Gate{"CD gate<br/>pass · warn · block"}
    Gate -->|"fails closed"| K8s["Kubernetes admission<br/>signing + provenance"]
    Imports["Imports<br/>cloud posture · other scanners"] --> API
```

## Tech stack

| Layer | Technology |
| --- | --- |
| **Engine + CLI** | Python 3.10+, the `myelin` command; built-in engines alongside bundled OSS scanners, normalised into one schema |
| **Backend** | Python 3.10+, FastAPI, PostgreSQL with row-level security |
| **Console** | Single-page web console served by the API |
| **Deploy** | Docker Compose (demo, light-core, enterprise) and a Helm chart for Kubernetes |
| **Identity** | OIDC SSO (Keycloak, Entra ID, Okta, Auth0, Ping, Google), MFA with step-up, six-role RBAC |
| **CI** | GitHub Actions: tests, security scan, Helm lint and image build |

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
myelin scan --image myregistry/app@sha256:…          # container image scan
myelin dast --target https://api.example.com --openapi spec.json   # only APIs you are authorised to test
myelin attest --image myregistry/app@sha256:… --sbom sbom.cdx.json   # cosign keyless sign + SBOM attestation
```

The platform and CLI images bundle Opengrep (with RAT Flea's own data-flow rule pack), Trivy, Gitleaks, Checkov and Bandit, and run them alongside the built-in engines, normalising their output and removing duplicates. Each scan records which areas it actually examined; reports list only those (see [docs/concepts/scanning.md](docs/concepts/scanning.md)). Ready-made pipeline templates are in [`ci-templates/`](ci-templates/).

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

# Dedicated VM (fast, no source build) or air-gapped bundle
sh scripts/install/install.sh                                                      # guide: docs/VM-INSTALL.md

# Kubernetes
helm upgrade --install myelin deploy/helm/myelin -f config/deploy/values-customer.example.yaml
```

**First installation?** Read [First-time setup and common issues](docs/getting-started/first-time-setup.md). OIDC sign-in (Keycloak, Entra ID, Okta, Auth0, Ping, Google), MFA with step-up, six-role RBAC, PostgreSQL row-level security for multi-tenancy, read-only cloud connectors and a hash-chained audit log are all included. No licence key is needed. See [identity](docs/enterprise/IDENTITY.md), [multi-tenancy](docs/enterprise/MULTI-TENANCY.md), [connectors](docs/enterprise/CONNECTORS.md) and [operations](docs/enterprise/OPERATIONS.md).

## Security model

- **One policy, every stage** — versioned and immutable, published only after independent (four-eyes) approval; exceptions are time-boxed, exactly scoped and cannot be self-approved.
- **The gate fails closed** — an unscanned commit is blocked; `--require` blocks when a check did not run, so a green gate means complete coverage.
- **Your code stays yours** — runs on your own machine or air-gapped; source code is not uploaded. An optional model review can be pointed at a model inside your network.
- **Identity and isolation** — OIDC SSO with MFA step-up, six-role RBAC, and PostgreSQL row-level security so one tenant can never read another's data.
- **Verifiable trail** — a hash-chained audit log, with signing, SLSA provenance, SBOM attestation and admission verification binding a decision to the artifact.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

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
python -m pytest -q backend/tests engine/tests          # PostgreSQL tests skip without a database
MYELIN_TEST_PG="host=localhost port=5432 user=postgres password=..." python -m pytest -q backend/tests engine/tests
```

## Documentation

| Document | Contents |
| --- | --- |
| [Console user guide](docs/CONSOLE-GUIDE.md) | Every console section: navigation, scanning, reports, cloud/runtime and governance. |
| [What we scan](docs/concepts/scanning.md) | Engines, what each examines, and what a scan records. |
| [Release gates](docs/RELEASE-GATES.md) | The CD gate, release manifest, bound approvals, change control and rollback. |
| [Trust center](docs/TRUST-CENTER.md) | What the platform does and does not claim, and how to verify it. |
| [Editions](docs/EDITIONS.md) | Community and Enterprise, and what each includes. |
| [Regulation, agents and the test planner](docs/REGULATION-AND-AGENTS.md) | EU CRA and Indian regulation packs, MCP guard, and the live-API test planner. |
| [First-time setup](docs/getting-started/first-time-setup.md) | Installation and the common issues. |
| [Linux VM install](docs/VM-INSTALL.md) · [Light-core install](docs/LITE-INSTALL.md) | Fast, no-build deployment, including air-gapped. |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md); pull requests need the [Contributor Licence Agreement](CLA.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## RAT Flea Cyber product family

This project is one part of the RAT Flea Cyber family. Use the other products with it.

| Product | What it does | Repository |
| --- | --- | --- |
| **RAT Flea Cortex** | OT, IIoT and IoT SIEM + SOAR. Detects and responds safely near live processes. | [ratflea-cortex](https://github.com/sudheerkumard/ratflea-cortex) |
| **RAT Flea DevSec** _(you are here)_ | DevSecOps and cloud-native application protection. 17 engines, from code to runtime. | [nervve-devsecops](https://github.com/sudheerkumard/nervve-devsecops) |
| **RAT Flea PenTest** | Authorised penetration testing. Scope-gated testing, evidence-based validation and reports. | [Rat-Flea-PenTest](https://github.com/sudheerkumard/Rat-Flea-PenTest) |
| **All products** | Product hub, profile and contact. | [sudheerkumard](https://github.com/sudheerkumard/sudheerkumard) |

**How the family connects:** DevSec finds risk in code and cloud. PenTest proves the risk with evidence. Cortex detects and responds in OT, IIoT and IoT. Each product shares one asset inventory and one risk score.

## Licence

RAT Flea DevSec Community edition is licensed under the GNU Affero General Public License v3.0 only ([LICENSE](LICENSE)). If you run a modified version as a network service, the AGPL requires you to offer its source to the users of that service. Commercial licences (for use without AGPL obligations), support and customisation are available through <https://github.com/sudheerkumard/nervve-devsecops>. Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); see [NOTICE.md](NOTICE.md) for names and trademarks.

---

<div align="center">

**RAT Flea DevSec** · Part of the **RAT Flea Cyber** product family · [ratfleacyber.com](https://ratfleacyber.com)

![RAT Flea Cyber](https://img.shields.io/badge/RAT_FLEA_CYBER-PRODUCT_FAMILY-0b5fa5?style=flat-square&labelColor=0c1218)

Free and open source under AGPL-3.0 · © 2026 Sudheer Kumar · Framework mappings support readiness, not certification.

</div>

---
title: RAT Flea DevSec documentation
description: "Open-source DevSecOps platform for SAST, SCA, DAST, secrets, SBOM, container, Kubernetes, cloud and software supply-chain security, with one risk score and one release policy. Runs air-gapped."
hide:
  - navigation
  - toc
---

<div class="nm-hero" markdown>

<span class="nm-eyebrow">RAT Flea DevSec and cloud-native application protection</span>

# Secure the code, the pipeline, the cloud and the workload, with one policy

One finding queue for seventeen engines, from a developer's commit to a running container. Every result is ranked by how
an attacker would actually use it, gated by one policy, routed to its owner and proven to auditors.

[Get started](getting-started/quick-start.md){ .md-button .md-button--primary } [Evaluate it](getting-started/evaluate.md){ .md-button }
[Architecture](getting-started/architecture.md){ .md-button }
[Data flow](getting-started/data-flow.md){ .md-button }
[Console user guide](CONSOLE-GUIDE.md){ .md-button }

</div>

![RAT Flea DevSec platform architecture](assets/diagrams/architecture.svg){ .nm-diagram }

## Where do you want to start?

<div class="grid cards" markdown>

-   :material-rocket-launch-outline:{ .lg .middle } **Get started**

    ---

    Run the demo in a minute, install the enterprise stack, connect your first repository.

    [:octicons-arrow-right-24: Quick start](getting-started/quick-start.md)

-   :material-sitemap-outline:{ .lg .middle } **Understand the platform**

    ---

    Components, how data moves, what is stored and how a finding is built.

    [:octicons-arrow-right-24: Architecture](getting-started/architecture.md)

-   :material-source-branch:{ .lg .middle } **Secure the pipeline**

    ---

    Scan repositories, gate CI and CD, sign artifacts and enforce at Kubernetes admission.

    [:octicons-arrow-right-24: Scan a repository](SCAN-A-REPOSITORY.md)

-   :material-cloud-lock-outline:{ .lg .middle } **Protect the cloud and runtime**

    ---

    Cloud and Kubernetes posture, identities, runtime detections and attack paths.

    [:octicons-arrow-right-24: Cloud security](CLOUD-SECURITY.md)

-   :material-shield-check-outline:{ .lg .middle } **Security and compliance**

    ---

    Trust boundaries, tenant isolation, evidence integrity and framework mapping.

    [:octicons-arrow-right-24: Security architecture](security/architecture.md)

-   :material-scale-balance:{ .lg .middle } **Regulation, agents and live-API testing**

    ---

    EU CRA drafts, Indian regulation readiness, MCP governance, pull request comments and a test planner.

    [:octicons-arrow-right-24: Regulation packs and more](REGULATION-AND-AGENTS.md)

-   :material-lock-check-outline:{ .lg .middle } **Trust and editions**

    ---

    What leaves your network, how to verify a release, and what Community and Enterprise include.

    [:octicons-arrow-right-24: Trust center](TRUST-CENTER.md) · [Editions](EDITIONS.md)

-   :material-book-open-variant:{ .lg .middle } **Reference**

    ---

    Every rule, API operation, CLI option and setting, generated from the product.

    [:octicons-arrow-right-24: Rules](reference/rules.md)

</div>

## What makes it different

<div class="grid" markdown>

<div class="nm-stat" markdown>**17**<br><span>engines from code to runtime in one finding schema</span></div>
<div class="nm-stat" markdown>**907**<br><span>built-in rules across the engines, with test coverage listed in the reference</span></div>
<div class="nm-stat" markdown>**1**<br><span>policy enforced in the IDE, the pipeline, admission and the cloud</span></div>
<div class="nm-stat" markdown>**0**<br><span>lines of source code leave your runner</span></div>

</div>

- **The pipeline is part of the attack surface.** CI and CD definitions are checked against the OWASP Top 10 CI/CD risks, and the gate result is signed onto the image.
- **Prioritisation you can explain.** The RAT Flea Risk Score shows every component: impact, EPSS, CISA KEV, reachability, exposure, runtime evidence and attack paths.
- **Code to cloud to runtime.** Cloud, cluster and runtime findings are linked to the repository and file that created them, and attack paths show the one link to break.
- **Proof, not screenshots.** Framework-mapped reports, VEX, SBOM and CBOM, a hash-chained audit log.

!!! note "Documentation conventions"
    Screenshots show the fictional demo tenant *Orion Financial Group*. Figures in them are illustrative. Product
    names of other vendors are trademarks of their owners and are named only to identify compatible products.

## Common questions

### What is DevSecOps?

DevSecOps builds security testing into every stage of software delivery: the editor, the pull request, the build
pipeline, the cloud and the running workload. Problems are found and fixed early, not after release.

### Which security testing does RAT Flea DevSec cover?

Static analysis (SAST), dependency and licence analysis (SCA) with SBOMs, secrets scanning, infrastructure as code,
containers and Kubernetes, live application and API testing (DAST), CI/CD pipeline posture, software supply-chain
attacks, mobile apps, personal-data discovery, cloud posture, identity risk, and AI and MCP security. See
[what it scans](WHAT-WE-SCAN.md).

### Is there an open-source edition?

Yes. The Community edition is open source under the GNU AGPL-3.0 and is on
[GitHub](https://github.com/sudheerkumard/nervve-devsecops). See [the editions](EDITIONS.md).

### Can it run without internet access?

Yes. Scans run where the code is, source code is not uploaded, and the product works air-gapped with offline
vulnerability, licence and end-of-life data. See the [trust center](TRUST-CENTER.md).

### Does it help with the EU Cyber Resilience Act and SBOM rules?

It produces SBOMs in CycloneDX and SPDX, tracks the Article 14 reporting clocks, prepares draft notifications for a
person to review, and has a readiness view for CERT-In, RBI, SEBI and the DPDP Act. These are aids, not audit opinions.
See [regulation packs](REGULATION-AND-AGENTS.md).

### Does it secure AI-generated code and AI agents?

Yes. It checks packages that AI assistants suggest for look-alike and invented names, scans for LLM, agent and RAG
weaknesses, audits the MCP servers agents use, and gives AI coding assistants a gate to check before they write. See
[AI features](AI-FEATURES.md).

---
description: "Why use RAT Flea DevSec instead of wiring open-source scanners together yourself: correlation, one policy, evidence, offline use and compliance mapping."
---

# RAT Flea DevSec compared with wiring open-source tools yourself

RAT Flea DevSec runs well-known open-source scanners (Opengrep, Trivy, Gitleaks, Checkov, Bandit) and
its own engines. A fair question is: why not run those tools directly and join their output yourself?
This page gives the honest answer and what proof exists today.

## What the tools alone give you

Each scanner is good at its job. Run separately, each has its own output format, severity scale, rule
ids, configuration and CI step. You get several lists of findings. You do not automatically get one
priority, one policy or one audit record.

## What RAT Flea DevSec adds

| Area | What the platform adds | Where to check |
|---|---|---|
| One finding model | Code, dependencies, secrets, IaC, containers, pipelines, cloud and runtime results are normalised into one schema with deduplication across engines. | `engine/myelin_engine/normalize.py` and the sample data in the console |
| One risk score | CVSS, EPSS, CISA KEV, reachability, internet exposure and attack paths feed one priority and SLA. | `engine/myelin_engine/scoring.py`, findings in the console |
| One policy at every gate | The same YAML or OPA/Rego policy drives the pre-commit hook, pull request check, pipeline gate, image check and Kubernetes admission. | `policies/`, [Policy governance](POLICY-GOVERNANCE.md) |
| Evidence and audit | Hash-chained audit log of decisions, signed release evidence, VEX/CSAF statements that stay visible and never close a finding alone. | [Trust center](TRUST-CENTER.md), [Policy governance](POLICY-GOVERNANCE.md) |
| Offline and air-gap operation | Offline advisory pack, local AI assistant, no call home, optional telemetry off by default. | [Offline advisory pack](OFFLINE-ADVISORY-PACK.md) |
| Compliance mapping | Findings mapped to OWASP, PCI DSS, ISO 27001, NIST SSDF and SOC 2 control references for evidence packs. | `backend/app/frameworks.py`, reports in the console |

These are the reasons to buy the platform rather than glue scripts together. They are real features in
the source. They are not a claim that the platform detects more than the bundled tools on every
codebase.

## Proof, including the limits

- **Detection accuracy:** measured with the public OWASP Benchmark and a labelled precision corpus.
  Java scores 87% (tuned on that set, so an upper bound). Python scores 40% on the held-out half.
  Weak spots are listed openly in [Accuracy](ACCURACY.md).
- **Self-scan:** each release carries a scan of the product's own repository, with what was and was
  not examined.
- **Independent assurance:** not done yet. No SOC 2, ISO 27001 or third-party penetration test report
  exists. See [Trust center](TRUST-CENTER.md).
- **Customers:** no public reference customers or case studies are claimed.

## Where the tools may be enough

A single repository, one scanner type, no compliance evidence and no multi-team policy needs can often
be met by running the open-source tools directly. RAT Flea DevSec adds the most value when several
teams, several scan types, release gates, audit evidence or air-gapped operation are needed at once.

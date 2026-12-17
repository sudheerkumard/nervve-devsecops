---
description: "The RAT Flea DevSec trust center: what data stays on your servers, what we publish, how to verify a release, and what is and is not certified."
---

# Trust center

RAT Flea DevSec Product designed and developed by Sudheer Kumar.

What a security or procurement team needs to decide whether to run RAT Flea DevSec, in one place. Each statement says
where you can check it. Where we cannot show evidence yet, this page says so.

*Last reviewed: 12 December 2026, for release 1.10.0. The review date and the release it covers change with every release.*

## At a glance

| Question | Answer | Check it |
|---|---|---|
| Where does your data live? | In your own installation: your servers, your cloud account or an air-gapped site. | Deployment SOP |
| Does the product send your code to us? | No. Scans run in your runner or on your server, and source code is not uploaded anywhere. | [Data flow](getting-started/data-flow.md) |
| Does it call home or send usage data? | Not by default. Anonymous usage statistics exist but stay off unless a person runs `myelin telemetry enable`. There is no call home, and licence keys are verified offline. | `myelin telemetry show` prints exactly what would be sent. Run it in [offline mode](OFFLINE-ADVISORY-PACK.md) with outbound traffic blocked: it works, and statistics are never sent. See [usage statistics](USAGE-STATISTICS.md). |
| Which subprocessors process your data? | None. We do not host or receive your data in a self-hosted deployment. | [Security questionnaire](security/SECURITY-QUESTIONNAIRE.md) |
| Who can read the source? | Anyone. The Community edition is open source under AGPL-3.0. | [Repository](https://github.com/sudheerkumard/nervve-devsecops) |
| How do I know a release is genuine? | Images and release files are signed; each release carries our own scan of it. | [Verify a release](security/VERIFY-A-RELEASE.md) |
| How do I report a vulnerability? | Privately, through GitHub. Acknowledged within 3 business days. | [security.txt](https://sudheerkumard.github.io/nervve-devsecops/.well-known/security.txt) and the [policy](https://github.com/sudheerkumard/nervve-devsecops/blob/main/SECURITY.md) |

## What leaves your network when you scan

Source code and secrets stay where the scan runs. When the scan has internet access it looks up **public** data about
the components it found, and sends only the identifiers needed for the lookup (package name and version, CVE number, product name):

| Service | Why | What is sent |
|---|---|---|
| OSV (`api.osv.dev`) | Known vulnerabilities and malicious packages | Package names and versions |
| NVD (`services.nvd.nist.gov`) | Vulnerabilities in native libraries and firmware | Product and version identifiers |
| FIRST EPSS (`api.first.org`) | Exploit probability | CVE numbers |
| CISA (`www.cisa.gov`) | Known exploited vulnerabilities catalogue | Nothing; the catalogue is downloaded |
| endoflife.date | Support dates of runtimes and platforms | Product names |
| Package registries | Licence of an exact package version | Package name and version |

Set `MYELIN_OFFLINE=1`, or run in an air-gapped network with the [offline advisory pack](OFFLINE-ADVISORY-PACK.md), and
none of these calls are made. Optional features send data only when you enable them: ticket and chat connectors send the
finding you route to the system you chose, and AI-assisted features use a model provider only if you configure one;
even then, no secrets and no code are sent unless you enable that. A scan states which advisory sources it used, and warns when the main one could not be reached.

## Where data flows inside your installation

![Trust boundaries](assets/diagrams/trust-boundaries.svg){ .nm-diagram }

The flows, the controls on each and the controls inside the platform (tenant isolation, authorisation, secrets, integrity)
are in [Security architecture](security/architecture.md). The end-to-end flow of one change is in [Data flow](getting-started/data-flow.md).

## Evidence you can check without trusting us

| Claim | Evidence |
|---|---|
| Every release is scanned by the product itself | `RELEASE-PROOF-<version>.md`, `self-scan-<version>.json` and the SARIF file are attached to each release, signed. They list what was found, what was left out of the scan and what was not examined. |
| Release files and images are the ones our pipeline built | Keyless signatures and build provenance; the commands are in [Verify a release](security/VERIFY-A-RELEASE.md). |
| What is inside the image | A CycloneDX SBOM attached to the release and to the image. |
| Which vulnerabilities in our dependencies apply | An OpenVEX file attached to the release and to the image. |
| How the repository is run | OpenSSF Scorecard runs weekly on the public repository (workflow `scorecard.yml`); results are published to the public Scorecard service. |
| How accurate the detection is | [Accuracy](ACCURACY.md): the method, the benchmark scripts and the numbers, including the weak spots. |
| How the platform is built and tested | Every build runs the test suite against a real PostgreSQL database, scans the repository with the product, audits dependencies, checks for secrets and fails on fixable critical or high image vulnerabilities. |

## Independent assurance: where we stand

RAT Flea DevSec does not currently hold a SOC 2 or ISO/IEC 27001 report, and no independent penetration test summary is
published yet. We would rather say that than imply otherwise. What you can do today:

* read the source and run the [prepared answers](security/SECURITY-QUESTIONNAIRE.md) against it;
* verify releases and rerun our scan of ourselves;
* run the product in your own environment, where your own assurance applies;
* ask for the current status of any assessment in progress, through the support channel in your agreement.

## What we do not scan

A clean scan covers only what was examined. Every scan lists the areas it examined, the areas it examined partly, and the
areas that did not apply. Kinds of testing no scan here performs:

* fuzz testing (import your fuzzer's results as SARIF);
* in-process agents (IAST, RASP);
* on-device mobile testing, such as runtime hooking and root or jailbreak bypass;
* manual penetration testing, threat modelling and business-logic review;
* smart-contract languages, and languages without bundled rules (Perl, Elixir, Lua, R, COBOL), where SARIF import works;
* Windows and macOS hosts and network appliances, which are covered through their software inventory (SBOM).

The complete list, with what is covered partly, is in [Security testing coverage](reference/testing-coverage.md) and
[What we scan](WHAT-WE-SCAN.md).

## Reporting a vulnerability

Report privately through GitHub's "Report a vulnerability" on the repository, or from the support channel named in your
agreement, marked "Security". We acknowledge within 3 business days, assess within 7, and fix critical and high issues
typically within 30 days, then disclose together with the reporter. Good-faith research under this policy has safe harbour.
The machine-readable contact is [security.txt](https://sudheerkumard.github.io/nervve-devsecops/.well-known/security.txt).

## Documents

* [Security questionnaire: prepared answers](security/SECURITY-QUESTIONNAIRE.md)
* [Security architecture](security/architecture.md)
* [Data processing addendum](legal/DATA-PROCESSING-ADDENDUM.md)
* [Support and service levels](legal/SUPPORT-AND-SERVICE-LEVELS.md)
* [Acceptable use policy](legal/ACCEPTABLE-USE-POLICY.md)

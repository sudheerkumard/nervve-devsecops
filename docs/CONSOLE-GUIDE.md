# Console user guide

This guide is the operational starting point for every navigation section in RAT Flea DevSec. It applies to Community and Enterprise, including the Light Core and full deployments. The security engines are shared; Enterprise adds operational automation, licensing and support. A visible page, a preview or a successful login is not proof that a scanner or connector has run.

## 1. Sign in, navigate and prepare

- On Windows Light Core, start with [Light Core installation](LITE-INSTALL.md). Open https://localhost:8445 and create or sign in to your workspace. For full deployment, use [Windows evaluation](ENTERPRISE-WINDOWS.md), [VM installation](VM-INSTALL.md) or [identity configuration](enterprise/IDENTITY.md).
- The left navigation is grouped by purpose. Select a heading or its chevron to expand/collapse it; Security, Governance and Enterprise also have smaller subsections. **Expand all** and **Collapse all** control all headings. **Search features** finds pages by name and section; clear it to return to your saved layout. The current page's parent sections open automatically when navigating. The browser remembers expansion and theme preferences locally.
- **User guide** opens this document in a browser tab; **Theme** switches between light and dark. Neither preference changes the workspace or any findings or permissions.
- Sign in with the least-privileged role for your job. Read-only users can review findings and evidence; scanning, connector management, policy changes, approvals and administration depend on the backend's permission checks. Independent approvals and MFA are still required where configured.
- A first repository scan may download advisory data. Start with one small repository; keep the scanner cache volume. For disconnected environments use [offline advisory packs](OFFLINE-ADVISORY-PACK.md). A repository scan does not automatically scan a deployed application, an actual container image, cloud account or running cluster.
- Light Core starts PostgreSQL and the API; Caddy is optional for local HTTPS. Add the vault for private-source credentials, the worker for supported background workloads, and ZAP for deep DAST only when needed. See the [Light Core guide](LITE-INSTALL.md) for their setup. With limited RAM, scan one repository at a time.
- Offline demo and Community previews do not perform live Enterprise administration. The authenticated console shows working Enterprise pages only where the Enterprise build and licence permit them. Read the [edition comparison](EDITIONS.md).

## 2. Start

<!-- route:welcome -->
### Getting started / Welcome

1. Select **Add a repository** and complete the first scan.
2. Review the onboarding steps; the progress indicator counts the three observable milestones (repository, scan, pipeline activity). Tickets and release approvals are optional setup steps, not automatically marked complete.
3. Open **Access tokens** or **Integrations** for the pipeline, and configure a policy and independent approvers if your delivery process requires them. Once scans have arrived, open **Executive overview**.
4. In offline/demo mode, Welcome is a customer briefing with a guided example; do not treat demo metrics as your organisation's data.

## 3. Security

### Overview & findings

<!-- route:overview -->
#### Executive overview

1. Complete a repository scan or ingest scan results. Open **Executive overview**.
2. Select **Leadership** for risk, remediation SLA, compliance alignment and the trend; **Security engineering** for KEV, exploit likelihood, reachability, secrets and top risks; **DevOps** for gate results, blocked builds and upgrade plans.
3. Select a linked chart or the corresponding navigation page to investigate. Use **Generate briefing** for a narrative from recorded figures. In live mode choose the audience report, **All three** or **CSV**.
4. With no scan evidence the page shows setup steps, not a fabricated risk score. Metrics describe imported/observed data and are not a security warranty.

<!-- route:findings -->
#### Findings

1. Filter by repository, engine, severity, priority or state; select a finding to see the file/location, CVE/CWE, RAT Flea Risk Score, exposure, evidence and recommended mitigation.
2. Review the affected version and reachability, set permitted analyst assessment, owner and due date, and record rationale. Revise code or dependencies. For exposed credentials, rotate/revoke them before removing the source leak.
3. Open a ticket or use an available reviewed AutoFix where applicable; never merge an automatic fix without code review and testing. Re-scan the same repository and verify closure. **Remediation plan**, **Export Excel** and **Export CSV** support offline review.
4. An evidence annotation or closed ticket is not proof of remediation. See [verification and triage](VERIFICATION.md).

<!-- route:graph -->
#### Risk graph

1. Scan repositories and ingest SBOM/build/cloud evidence as applicable. Open **Risk graph**.
2. Use **Risk paths** or **Full evidence**, select a component or repository, and use **Trace** / **Open finding** to inspect relationships.
3. Prioritize component upgrades that resolve multiple affected repositories. Only relationships supported by recorded evidence appear; an empty graph may mean inputs are missing. See [risk graph](RISK-GRAPH.md).

<!-- route:secgraph -->
#### Security graph

1. Connect a cloud account or cluster on **Cloud overview**, then open **Security graph**.
2. The graph ties the estate together — internet, accounts, workloads, identities, data stores, repositories and the weaknesses on them. The page highlights the **toxic combinations**: where internet exposure, an exploitable weakness and a privileged identity or reachable data store meet on one workload.
3. Review **data reachable from the internet** first, then work the toxic-combination list from critical down. Each path can be broken at its cheapest link — close the exposure, fix the weakness, or reduce the identity's rights. `GET /api/v1/cnapp/security-graph` and `GET /api/v1/cnapp/blast-radius?node=` return the same, read-only.

<!-- route:threatmodel -->
#### Threat model

1. Scan a repository, then open **Threat model** and choose the repository.
2. Review the STRIDE heat-map, the data-flow diagram and the threat list. Components, flows and threats are built from the scan; every threat cites real evidence (a finding id or a boundary-crossing flow), and structural threats cover each trust boundary even where no finding exists yet.
3. Tick **add AI-suggested threats** to enrich the model with the configured assistant (`MYELIN_AI_PROVIDER`); suggestions that do not name a real component are dropped. The threat model is advisory and changes no finding, gate or deployment.

<!-- route:intel -->
#### Vulnerability intelligence

1. Review advisory source health, known CVEs, exploit signals, EPSS and KEV.
2. An authorized operator can start **Sync OSV**, **Sync CISA KEV**, **Sync EPSS**, **Sync NVD**, **Sync GitHub Advisories** or **Sync Red Hat CSAF** where configured. Check synchronization status and errors rather than assuming a feed is current.
3. Review re-prioritized findings and scan coverage; external feeds require connectivity and sometimes credentials. For an air-gapped site use the [offline pack](OFFLINE-ADVISORY-PACK.md) and [advisory operations](SPDX-ADVISORY-FEED-OPERATIONS.md).

<!-- route:campaigns -->
#### Remediation campaigns

1. Scan code so open findings can be grouped by remediation target. Select the campaign, **Plan**, assign an owner, due date and rollout note, then **Save plan**.
2. A second authorized person approves or rejects. Raise tickets if configured, **Start**, fix and test the code, then mark **Fix submitted**.
3. Re-scan the repository to verify. A campaign becomes verified only through scan evidence, not because a ticket was closed.

<!-- route:vex -->
#### VEX / CSAF intelligence

1. Obtain a trusted supplier OpenVEX/CSAF JSON; select the format or auto-detect, paste it and **Validate document**.
2. Review CVE, exact package URL (PURL), status and justification. If authorized, **Record source document and matching annotations** to retain provenance.
3. Treat statements as evidence for human review; they do not automatically suppress findings or change policy. See [VEX lifecycle](VEX-LIFECYCLE.md) and [scanner import and VEX](SCANNER-IMPORT-AND-VEX.md).

### Repository & application

<!-- route:repos -->
#### Repositories: full source-code assessment

1. Open **Repositories → Add repository**. Enter a Git HTTPS URL, provider (auto-detection is available), branch (or default), and business criticality. Use no credential for public code; for private repositories use a minimum read-only provider credential and configure the vault first for the live database-backed deployment. Do not embed tokens in URLs or commit them.
2. Select **Add and scan**. Alternatively, **Import many** previews repository lists or an organization/group/project; select only repositories you are authorized to assess.
3. Wait for the individual scan to finish. The scanner selects applicable checks: SAST, SCA, secrets including available Git history, IaC, CI/CD posture, licenses, software supply-chain and AI configuration, with SBOM where applicable. Check **Coverage** for examined/partial/not-examined areas, scanner failures, unsupported languages and advisory sources.
4. Open **Full report**. Select Internal or External, prepared-for name, title and classification; **Open report** or **Download HTML**. In the report use **Download PDF / print** to save a PDF. External reports withhold sensitive evidence. Download **SBOM** (CycloneDX JSON) and **VEX** if required, and use **Findings → Export Excel/CSV** for remediation.
5. Correct issues, **Scan again** and compare the same branch and commit. **Export all** exports the inventory and latest reports. Removing a scan configuration is different from deleting with history; read the confirmation, retain required evidence, and never purge a live customer's history casually.

Useful guides: [scan a repository](SCAN-A-REPOSITORY.md), [import repositories](IMPORT-REPOSITORIES.md), [source providers](SOURCE-PROVIDERS.md), [what we scan](WHAT-WE-SCAN.md), [scan coverage](concepts/scanning.md), [assessment reports](ASSESSMENT-REPORTS.md).

<!-- route:apptest -->
#### Live app testing (DAST and API security)

1. Deploy an authorized test target and ensure the scanner can reach it. Register the base URL and, where available, OpenAPI specification. Use staging/test accounts with explicit scope; keep credentials in the vault. If the target is internal, configure the supported private-target settings rather than bypassing verification.
2. In **Live app testing**, **Register target**, supply name, environment/criticality, URLs and optional test identity settings; **Verify ownership** before testing. Review the **Test plan**. Choose only approved active checks and request limits.
3. Select **Run**. For deeper spider/passive or approved active ZAP scanning, configure the optional ZAP service and API connection per [DAST quick start](DAST-QUICKSTART.md). The built-in checks can operate without ZAP.
4. Open **Findings**, **Report** and coverage/limitations. Download HTML or print PDF. Repair, rerun against the same target/version, and connect the result to a release via the applicable workflow. This is automated security testing, not a replacement for manual business-logic/penetration testing. See [live app testing](LIVE-APP-TESTING-GUIDE.md).

<!-- route:scanners -->
#### Scanner intake

1. Run a supported scanner in your own authorized pipeline or laptop. Select its format and repository/commit, paste/import its structured report using **Import report**, or use the intake API as described in [scanner import and VEX](SCANNER-IMPORT-AND-VEX.md).
2. Review normalization errors, duplicates, evidence and new findings. Compare the source's coverage with the platform's checks. Imported results reflect that scanner's actual run, not additional testing performed by RAT Flea DevSec.

<!-- route:posture -->
#### Repository posture

1. Scan repository content and configure SCM/CI metadata where available.
2. Open Repository posture, select a repository, and review OSPS Baseline practice checks, failing controls and evidence.
3. Improve applicable protections in the source provider and pipeline, then collect/re-scan. A score is limited to collected evidence and does not imply that unobserved provider settings are secure.

### Delivery & release

<!-- route:pipelines -->
#### Pipelines & posture

1. Create a scoped pipeline key under **Integrations**, store it as a masked CI secret, and use the relevant template in [CI integration](CI-INTEGRATION.md); do not place credentials in the YAML.
2. Run a pipeline on a known commit; submit the scan, policy decision and metadata. Review recent runs and OWASP CI/CD Top 10 posture. Inspect a blocked run's findings and fix them.
3. Re-run the same required gates before promotion. Configure fail-closed behavior for missing checks and protect pipeline variables/artifacts.

<!-- route:releases -->
#### Releases & approvals

1. Configure the ordered release stages, mandatory scanners, policy gates, test/coverage criteria, DAST, penetration-test evidence, artifacts and approver roles as applicable using [release gates](RELEASE-GATES.md).
2. In CI, submit evidence for the exact commit and request promotion using the supported release CLI/template. Open **Releases & approvals** and expand check details; **Re-check** after evidence or fixes.
3. An independent permitted reviewer approves or rejects; perform MFA when required. Re-check immediately before deployment and report the actual outcome for DORA metrics. A requested or approved release is not proof that it was deployed. See [CD pipeline security](CD-PIPELINE-SECURITY.md).

<!-- route:integrity -->
#### Release integrity

1. Register build/artifact and promotion evidence, seal the manifest and report observed deployment/rollout metadata as described in [release gates](RELEASE-GATES.md) and [CD pipeline security](CD-PIPELINE-SECURITY.md).
2. Review approved versus running versions, manifest digests, targets and drift. Use **Classify an application** where permitted to record the correct ownership/criticality. Inspect exceptions and break-glass events; investigate deviations rather than declaring a deployment trustworthy from metadata alone.
3. Authorize and record emergency changes through the configured approval process, reconcile actual deployment state, and retain evidence. Enterprise event alerts add automated notification when configured.

<!-- route:baseline -->
#### Baseline gate

1. Record a known scan baseline for the appropriate repository/branch. Select the repository and baseline/current scan identifiers available in the view.
2. Select **Evaluate delta**. Review introduced, existing and resolved findings, the policy decision and scan comparability.
3. Use the gate in CI to prevent introducing new risk without treating existing debt as resolved; monitor existing findings and re-baseline only with a documented decision.

### Software supply chain

<!-- route:defence -->
#### Supply-chain defence

1. Scan manifests and pipelines with current advisories. Review malicious releases, suspicious/look-alike or unpublished packages, dependency hygiene and CI credential-exposure indicators.
2. Open the linked finding/repository, verify package identity, version, registry and evidence. Quarantine a confirmed affected dependency, rotate exposed credentials, use a trusted replacement and re-scan. See [supply-chain defence](SUPPLY-CHAIN-DEFENCE.md).

<!-- route:supply -->
#### Artifact integrity

1. Build the artifact, generate a real SBOM and provenance, sign/attest with the documented pipeline tools, and send metadata and evidence to the platform. Use an image digest rather than a mutable tag when possible.
2. Review recorded artifact integrity, SBOM and deployment/admission evidence. For actual container scanning use the CLI's supported image input (registry image or archive) with Trivy/built-ins as applicable; a source-repository scan is not an image scan.
3. Verify signatures, attestations and admission results in the deployment environment rather than interpreting a recorded “signed” flag as live verification. See [CD pipeline security](CD-PIPELINE-SECURITY.md).

<!-- route:licenses -->
#### Licence governance

1. Scan or import an SBOM with component versions and SPDX licence expressions. Open **Licence governance** and review policy violations/unknown licences.
2. Validate licence evidence with the package version/source; route exceptions to legal/approved policy owners. Export CSV for review and re-scan after changes. A licence flag is not legal advice; unknown is not necessarily allowed.

<!-- route:sboms -->
#### SBOM analysis

1. Upload CycloneDX/SPDX SBOM files or a ZIP and name the project as described in [SBOM analysis](SBOM-ANALYSIS.md). Select **Analyse**.
2. Review components, vulnerabilities, licences, versions and available remediation; download **Report**, **Excel**, **CSV** or **CycloneDX**.
3. Select projects for combined reports if needed. Keep original signed SBOMs for evidence; deleting projects is destructive. SBOM analysis does not inspect the source you did not supply.

<!-- route:crypto -->
#### Cryptography & PQC

1. Scan source/configuration. Review CBOM inventory, algorithms/protocols, quantum-vulnerable uses and readiness per repository.
2. Open linked findings, validate actual crypto use and required interoperability; plan migration according to organizational crypto policy. Re-scan after changes. A source CBOM cannot inventory cryptography deployed outside collected code/configuration.

## 4. Cloud & runtime

All following pages need an actual collected inventory or telemetry. Start with [cloud security](CLOUD-SECURITY.md). For live credentials, configure the vault and least-privileged collectors. Verify scope and collection time; an empty result without inventory is not a clean scan.

<!-- route:cnapp -->
### Cloud overview

1. Open **Cloud overview → Connect a cloud account or cluster**. Select Azure, AWS, GCP or Kubernetes, supply the approved scope and a read-only credential, and **Add and collect**. Alternatively choose an exported inventory file and **Upload and analyse**.
2. Review account/cluster status, resource/identity counts, collection errors, attack paths and code-to-cloud relationships. Use **Collect now** for a new authorized snapshot.
3. Open a path's underlying finding; verify exposure, vulnerability and privilege together. Correlate code with runtime resources using documented tags/annotations; fix at source where possible.

<!-- route:cloud -->
### Cloud posture

1. Collect the appropriate subscription/account/project inventory in Cloud overview.
2. Filter by account and risk area; inspect misconfigurations and mapped checks. Validate in the provider with read-only access.
3. Remediate through approved IaC/cloud changes and collect again. It assesses the collected configuration, not every service in an uncollected region.

<!-- route:kubernetes -->
### Kubernetes posture

1. Connect or import a cluster inventory with a read-only role (no broad Secret access).
2. Inspect RBAC, namespace risks, workload security, isolation, exposure and control plane indicators. Trace each finding to the observed workload.
3. Correct manifests/policies, deploy through normal approval and collect again. Install separate runtime sensors for behavior.

<!-- route:identities -->
### Identities & entitlements

1. Collect cloud/Kubernetes identity and permission inventories through Cloud overview.
2. Inspect excessive/admin access and effective privilege findings against business need. Validate the principal and permission scope with the identity owner.
3. Apply least-privilege changes and collect again. Results are limited to the permissions and relationships collected.

<!-- route:runtime -->
### Runtime protection

1. Deploy approved Falco or Tetragon sensors and configure event forwarding with scoped ingestion credentials using [cloud security](CLOUD-SECURITY.md). A repository scan cannot create runtime telemetry.
2. Open **Runtime protection**, review latest events, mapped ATT&CK techniques and implicated workload/context.
3. Triage and respond via incident procedures, validate sensor health and ensure events arrive. No events may indicate missing telemetry rather than absence of attacks.

## 5. Governance

### Compliance & assurance

<!-- route:compliance -->
#### Compliance

1. Complete relevant assessments and collect operational evidence. Open **Compliance**, select the framework and inspect related findings, blocking conditions and control status.
2. Use the actual **Report** or **CSV** exports for a control evidence register. The per-control Export button may display a notification; verify that a file actually exists before treating it as audit evidence.
3. Supplement with manual governance/process evidence, exception rationale and control owner sign-off. Coverage and mappings are not certification.

<!-- route:cra -->
#### EU CRA readiness

1. Associate findings with the applicable product and review observed vulnerability signals and reporting-clock indicators.
2. Review Annex I evidence gaps and generate the applicable draft if the workflow offers one; have the accountable security/legal owner validate classification, dates and obligations.
3. Maintain incident/release evidence independently. Drafts are not submitted automatically and do not constitute legal compliance. See [regulation packs](REGULATION-AND-AGENTS.md).

<!-- route:india -->
#### Indian regulation

1. Scan or import inventory/SBOM and review the India readiness page and SBOM fields.
2. Select **Open report**. Review CERT-In-related SBOM guidance and RBI/SEBI/DPDP mappings against the actual organization and applicable scope.
3. Have compliance owners supply missing organizational and external evidence; do not interpret mapped checks as regulatory certification. See [regulation packs](REGULATION-AND-AGENTS.md).

<!-- route:teams -->
#### Team fix rates

1. Associate projects/repositories and findings with owning teams using the relevant management workflow.
2. Review open, fixed, median remediation time, and fix rates. Compare like-for-like scope and time periods; an unassigned team is a data-quality issue.
3. Prioritize backlog, review SLA outcomes and confirm a later scan recorded fixes.

<!-- route:audit -->
#### Audit log

1. Review actor, timestamp, event and detail for security decisions and administrative changes.
2. In a live deployment export **JSON lines** or **CSV** for your SIEM/audit process, with controlled access, retention and redaction as required.
3. Reconcile events against approval and scan records. Preserve original evidence before deleting project data.

### Policies & exceptions

<!-- route:policies -->
#### Policy as code

1. Review the effective YAML policy and enforcement points (PR, pipeline, deployment and admission). Use **Run simulation** for the on-screen approximate P0-based preview, not an authoritative policy decision.
2. For actual decisions, evaluate the configured policy against findings using the CLI/pipeline and check scanner completeness. Manage persistent policy versions in **Policy lifecycle**.
3. Pilot changes in monitor/warn before enforcement, with documented rollback. See [policy governance](POLICY-GOVERNANCE.md).

<!-- route:policyLifecycle -->
#### Policy lifecycle

1. Create an immutable draft with a policy name and valid policy JSON.
2. Select the version and **Request approval**. A different authorized reviewer records a note and approves/rejects with required MFA. Bind/inherit the approved version at the intended scope.
3. Test a known scan under the policy and verify the recorded version/decision. To undo a change, create a rollback draft and repeat the approval process; do not edit approved history.

<!-- route:exceptions -->
#### Exception register

1. Select repository/project/organization scope, scope key, exact finding match JSON, business justification and expiry.
2. Submit the request; authorize through a separate MFA-authenticated approver with a review note. Never use exclusions as a substitute for fixing a vulnerability.
3. Review expiry, matching evidence and applicable compensating controls. Re-evaluate policy; an expired/rejected request is not an active exception.

<!-- route:memory -->
#### Triage memory

1. Create triage decisions from observed findings with a clear reason. Review proposed reusable patterns in **Triage memory**.
2. Independently approve eligible decisions or keep them **Advice only**; disable or delete obsolete rules if authorized.
3. Verify behavior against a later scan. Unproven or broad matches should not silently hide risk. See [verification](VERIFICATION.md).

<!-- route:mcpguard -->
#### MCP governance

1. From a trusted MCP tool inventory, supply the server name and tool list JSON. Do not execute a tool just to obtain an inventory.
2. Optionally upload/paste the lock data for comparison; select **Check and create lock**. Review flagged descriptions/instructions and tool changes.
3. Store an approved lock in controlled version history; compare subsequent revisions and require human approval for changes. See [regulation and agents](REGULATION-AND-AGENTS.md).

### Access & integrations

<!-- route:users -->
#### Users & access

1. With an administrative role, invite a local user with full name, work email and least-privileged role. Configure invitation/email delivery if required; external OIDC users follow the configured identity mapping.
2. Review active users, save role changes, disable leavers and use invitation/reset operations as applicable. Enforce appropriate MFA and session policy.
3. Confirm access with a test user and audit the resulting event. See [identity](enterprise/IDENTITY.md) and [multi-tenancy](enterprise/MULTI-TENANCY.md).

<!-- route:tokens -->
#### Access tokens

1. Sign in and select **Create a token**, enter a descriptive name and expiry. Copy the token once to a secure credential store.
2. Use the personal token in approved CLI/scripts/AI clients; it acts with the user's permissions. Prefer separately scoped integration credentials for unattended pipelines. Revoke lost or unused tokens. See [access tokens](ACCESS-TOKENS.md).

<!-- route:integrations -->
#### Integrations

1. Create an approved tenant API key for CI scan ingestion and store it in the CI secret store. Configure the pipeline using [CI integration](CI-INTEGRATION.md).
2. Add the required supported ticketing system with least-privileged credentials, test the connection, and use a verified finding to create a test ticket. Configure alerts, external report intake and SIEM forwarding using the relevant integration instructions.
3. Check successful ingestion, system/tenant ownership, outgoing notification and audit records. Do not expose tokens in logs. Two-way ticket synchronization and advanced scheduling require Enterprise; see [ticketing](TICKETING.md).

## 6. Enterprise

Community shows Enterprise previews (ENT) so users can evaluate workflows; the private Enterprise build injects the functional pages. The visible controls depend on edition, licence, permissions, configuration and evidence. These are not a promise that every customer has these services activated.

<!-- route:eecc -->
<!-- route:entcc -->
### Command centre

For a licensed live Enterprise workspace, collect scans, business-unit assignments, releases and deployments; open **Command centre**, select scope/time as available, review consolidated risk, SLA and DORA evidence, and export the board pack when offered. Confirm data coverage before presenting a metric.

<!-- route:eeunits -->
<!-- route:entunits -->
### Business units

With Enterprise administration, open **Business units**, add a unit with name, ownership, admins and SLA goal, map the intended repository/project data, and save. Verify users see only intended scoped data and risk aggregates correspond to mapped repositories; changes to units require audit and access review.

<!-- route:eereports -->
<!-- route:entnotify -->
### Reports & escalation

In Enterprise, configure permitted Teams/Slack/webhook/email channels, **Add channel**, send a test, select report schedules and recipients, configure alert rules and overdue/SLA escalation, preview and save. Verify a test digest/event and record delivery/error status. Use test messages only to approved destinations.

<!-- route:eechange -->
<!-- route:entchange -->
### Change control

In Enterprise, configure the documented source-provider deployment protection and ITSM connection (store secrets securely), map stages and approval mode, save, then run a trial deployment with a real commit and evidence. Verify the change request and CAB decision, recheck policy and record actual deployment; do not bypass failed checks.

<!-- route:eesync -->
<!-- route:entsync -->
### Ticket sync

In Enterprise, configure a supported ticketing integration, enable two-way sync, set refresh interval and closed-but-unfixed policy, and **Read tickets now** for an initial trial. Configure per-integration webhook credentials where supported. Compare ticket status and owner to findings; a closed ticket does not verify a fix.

<!-- route:eescim -->
<!-- route:entscim -->
### User provisioning

In Enterprise, configure SCIM with the approved IdP, create a tenant-specific token, map groups to permitted roles, save then provision a test user. Test deactivation and revocation of sessions/tokens, verify audit records and rotate the token. The preview is read-only in Community.

<!-- route:eedrift -->
### Drift & break-glass alerts

Community preview describes the Enterprise event-notification flow. In the live Enterprise build, configure deployment drift/break-glass alert rules under **Reports & escalation**; record approved and observed deployments through **Release integrity**. Test with a controlled non-production deviation and verify the notification, reconciliation, independent approval and audit evidence. Do not manufacture a production exception to test alerts.

<!-- route:eefit -->
### Your numbers with Enterprise

Community preview illustrates additional automation using recorded counts. Review assumptions alongside your own scan coverage; these are illustrative scenarios, not measured savings or an activated service.

<!-- route:eeai -->
<!-- route:entmcp -->
### AI assistant access

In Enterprise, configure MCP access, permissions/scopes and allowed clients under **AI assistant access**. Save, provision a personal scoped token as documented, configure an approved MCP client and test a read-only query. Review tool inventory, authorization and audit events. Do not grant assistants write privileges or expose secrets by default. In Community, use supported CLI/agent tools and the preview as applicable.

<!-- route:eeedition -->
<!-- route:eerequest -->
### Community vs Enterprise / Request Enterprise

Compare actual supported engines and automation against your needs. Community and Enterprise share scanning capabilities, while advanced operational workflows require the Enterprise build/licence. Use the request form if present to arrange a trial or commercial discussion; it does not automatically order or unlock features. See [editions](EDITIONS.md).

## 7. Demo and About / Commercial

<!-- route:live -->
### Live scan demonstration

In demo mode select **Live scan → Start scan** to run the supplied intentionally vulnerable sample where a demo API is configured. Inspect findings and the gate as a learning example. Offline snapshots are illustrative, and the live authenticated console hides the Demo group; scan your own repository from **Repositories**.

### Editions

If present in the Enterprise build, review the edition comparison with the publisher and choose the edition that matches your feature, deployment and support needs; the screen is informational.

<!-- route:why -->
### Why RAT Flea DevSec

Read the product overview and evidence/coverage descriptions. Use it alongside your own proof-of-concept scan, not as a substitute for that validation. Compare [features](getting-started/features.md), [accuracy](ACCURACY.md) and [testing coverage](reference/testing-coverage.md).

## 8. Deliver a complete assessment

1. Record repository, branch, exact commit, target, scan date and the tools/versions. For an artifact or runtime assessment record the image digest or deployed version and environment.
2. Collect the repository **Full report**, **Coverage**, **SBOM**, the findings CSV/Excel and evidence of the gate; include any separate authorized DAST, cloud, container/runtime and manual testing reports that are in scope.
3. Triage critical/high/KEV findings based on verified exploitability and business criticality. Confirm secret rotation and package fixes, not only the UI status.
4. Fix, re-scan and compare the results. Note omitted or failed checks, unsupported language/target limitations, advisory freshness and evidence boundaries.
5. Keep original reports in the approved retention location. Internal reports contain technical evidence; select the external report option for customer distribution and review redaction first.

## 9. Upgrade to the updated console

The console is bundled in the platform image. A Git pull alone cannot replace a running container.
This repository now follows the `stable-enterprise` image channel. On main, CI builds and signs the
commit image, runs unit and security checks, browser tests, the built-image database and authentication
smoke test, and Helm validation before promoting its digest. PRs never advance the channel.

For Windows Light Core, finish scans and back up the database/evidence before updating. Stop the stack
before switching Git branches to avoid Docker Desktop stale bind mounts:

~~~powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -Stop
git switch main
git pull --ff-only origin main
powershell -ExecutionPolicy Bypass -File scripts\windows\start-lite.ps1 -LocalAuth -TrustLocalCA
~~~

The launcher checks the registry every startup and pins the selected channel digest for the API, migrations
and worker. Only changed image layers are downloaded. The full Windows stack uses the same mechanism
via `start-enterprise.ps1`. A failed pull stops the upgrade before migrations; an old cached image is
never silently substituted. The first channel is available only after the new main CI succeeds.

For deliberate offline startup/rollback, select a tested immutable image or already loaded source-build tag
with `-Image <reference> -Offline`. For raw Compose, set the appropriate image override and
`MYELIN_PLATFORM_PULL_POLICY=missing` for a cached image or leave the default `always` for registry
checking. This is controlled startup update enforcement, not background container replacement.
Keep your existing environment file, evidence, and database volumes; never use a volume-deleting reset
to update the console. See [upgrading](getting-started/upgrading.md) for details.

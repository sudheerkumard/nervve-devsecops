# Changelog — RAT Flea DevSec

All notable changes to RAT Flea DevSec are recorded here. Versions follow [Semantic Versioning](https://semver.org):
MAJOR for breaking changes, MINOR for new features, PATCH for fixes. Each section is turned into release notes by
`scripts/release/notes.py` when a version is tagged.

## [Unreleased]

### Added
- **Customer readiness capabilities.** Shared endpoints for remediation ownership, SLA and escalation
  (`/api/v1/remediation/*`), developer-facing fix snippets and notifications (`/api/v1/developer-feedback/*`),
  release supply-chain verification (`/api/v1/release/*`), policy-as-code evaluation (`/api/v1/policy/evaluate`),
  false-positive feedback and tuning (`/api/v1/false-positives/*`) and compliance evidence collection/export
  (`/api/v1/compliance/evidence`). A release workflow signs images and SBOMs and records provenance.
- **myRequest preset, live Wiz connector and native SIEM forwarding.** Ticketing now has a `myrequest` kind with
  default paths and field names, plus a `myrequest` change-control provider in Enterprise. A read-only Wiz connector
  reads open issues and vulnerability findings through the Wiz GraphQL API. Audit events can be forwarded to Azure
  Monitor Logs (DCR), Splunk HEC or a generic HTTPS webhook (`/api/v1/siem`). See `docs/TICKETING.md`,
  `docs/enterprise/CONNECTORS.md` and `docs/enterprise/SIEM.md`. Live provider APIs were not tested in this change.
- **Local user management, invitations and enforced MFA policy.** New console page **Users & access** and API
  (`/api/v1/users`, `/api/v1/security/policy`) list users, invite a local user with a role, change roles, disable or
  enable an account, resend invitations and send reset links. Disabling or changing a role revokes sessions and
  personal tokens. Invitation links are single-use and valid for 7 days (`/?invite_token=...`). A workspace MFA
  policy (`require_mfa`) blocks local sign-in until the user sets up an authenticator, with a password-checked,
  rate-limited setup step. The last administrator cannot be disabled or demoted. Migration 0023 adds
  `users.disabled` and invite tokens.
- **Brand aliases without breaking existing installs.** The CLI is available as `ratflea` while `myelin` keeps
  working. Settings check `RATFLEA_*` first and fall back to `MYELIN_*`. The Python distribution is now
  `ratflea-devsec`; the import package and database names stay the same for now. See `docs/BRAND.md`.
- **Commercial and comparison pages.** `docs/COMMERCIAL.md` explains editions, the commercial licence, support and
  service levels, and contact-for-quote with no invented prices. `docs/COMPARISON.md` explains the value beside
  bundling open-source tools and points to real proof and honest limits (no certification, customers or
  unmeasured accuracy claims).
- **Numeric and logic bug-class rules.** New built-in SAST checks cover off-by-one loop bounds, division by a
  request value, modulo bias, unsafe decimal conversion from floating point, and integer overflow in C allocation
  size arithmetic. Samples and expectations are in the labelled benchmark corpus; they have not yet been measured
  on large real projects.
- **Built-in email and password sign-in, beside Keycloak/OIDC.** The sign-in page now offers a simple form like RAT Flea
  Pentest: email, password and an optional tenant slug, plus **Create a workspace** for a new organisation and owner.
  Optional TOTP MFA can be set up and enabled per local account; password change and MFA disable revoke sessions.
  Uses the same server-side session cookies, CSRF protection, RBAC, tenant isolation and audit log as OIDC sign-in.
  `MYELIN_LOCAL_AUTH=0` keeps an SSO-only installation; `MYELIN_ALLOW_REGISTRATION=0` stops self-service signup.
  Database migration 0021 adds the columns and two `SECURITY DEFINER` helpers (sign-in lookup, workspace creation).
- **Password reset and optional email verification for local accounts.** Reset and verification links use random,
  single-use, expiring tokens stored only as SHA-256 hashes; password reset revokes every local session and personal
  token of the account. Requests give the same generic answer for known and unknown emails, and are rate-limited per
  IP and per email. Optional SMTP settings (`MYELIN_SMTP_*`) send the links; `MYELIN_REQUIRE_EMAIL_VERIFICATION=1`
  blocks sign-in until the email is verified (default off). Migration 0022 adds the table, column and helper.

## [1.10.0] - 2026-11-29

### Highlights
- **SBOM analysis accounts for every component.** Container images, first-party projects and components with no package URL
  are no longer dropped: each one gets a status (scanned, learned, container, first-party, unversioned, unidentified) with
  the next step. Repository scans also list images, `apt-get` packages, `pip` and `npm -g` installs in Dockerfiles, project
  references and unversioned packages. An unreachable advisory service no longer stops an SBOM analysis that has
  operating-system packages.
- **Excel reports.** SBOM reports and the findings export download as a workbook: Executive Dashboard, Assessment, Repos
  Summary, All Original Component Records, Unique Component Versions, Repository-Component Mapping, a component and
  vulnerability correlation matrix, an input inventory, and detail tabs. CSV cells that start with `=`, `+`, `-` or `@` are
  written as text.
- **Learning from earlier scans.** The product remembers which ecosystem a package name belongs to and uses it to identify
  components with no package URL (`myelin sbom map` sets one by hand; `MYELIN_LEARNING=0` switches it off).
- **Optional usage statistics, off by default.** `myelin telemetry show` prints exactly what would be sent;
  `myelin telemetry enable` opts in. Never sent offline or with `DO_NOT_TRACK=1`. See [usage statistics](docs/USAGE-STATISTICS.md).
- **43 more detection rules (808 in total).** New checks for unrestricted file upload, missing request limits and timeouts,
  secrets written to logs, object lookups by request identifier (review prompts), native library and assembly loading, GraphQL
  depth and introspection, weak key-derivation iterations, and unsafe memory use in C and Rust. Dockerfile checks for unsigned
  package installs, credential files copied into the image and world-writable files. Each rule has labelled positive and
  negative samples; they have not yet been measured for false positives on large real-world projects.
- **78 more rules (886 in total) for older enterprise languages and native code.** Pattern rules for Visual Basic (VB.NET,
  VB6, VBA, VBScript), ColdFusion, COBOL (with embedded SQL and CICS), Delphi, RPG IV on IBM i, and Apache Struts
  configuration, actions and JSP pages. Data-flow rules for C and C++ that follow a number or text from input to a copy
  size, an array index, an allocation, a command or a format string. The older-language rules read the source text and
  do not follow values between files, so treat them as a review list. Each rule has labelled samples; none has been
  measured for false positives on large real-world projects.
- **A clean start for customers.** An instance without demo data now starts truly empty (the bundled sample cloud accounts
  are no longer loaded), the Welcome and Executive overview pages show a Getting started checklist driven by your real setup
  instead of "100, Strong", the demo-only controls are hidden in live mode, readiness and post-quantum scores show a dash
  until something has been scanned, and singular and plural wording is correct.
- **Customer-ready reports.** The SBOM report is rewritten as a document you can send: cover, document control, a summary
  written in plain sentences, scope and method, component inventory, each vulnerability with the exact upgrade, licences that
  need a decision, end of life, limitations, a sign-off block and an appendix. It prints to a paginated A4 PDF from any
  browser. The console asks for edition (internal or external), who it is prepared for, classification and title before it
  opens or downloads a report; the external edition leaves out internal file names.
- **Fix all in one pull request.** Every safe automatic fix for a repository, combined into a single pull or merge request
  (GitHub, GitLab, Azure DevOps), with the diff shown first. New fixes for Dockerfile root user and privileged containers.
  Findings with no safe change are listed, not patched.
- **Runtime signal.** `scripts/runtime/collect.py` sends the cluster's workload list; findings in deployed code are marked
  Running, and Exploitable here when the workload is reachable from outside and the finding is known or likely to be
  exploited. Exposure feeds the CISA SSVC decision.
- **VS Code extension.** Findings in the Problems panel on the file and line (`integrations/vscode`).
- **Trust center and release proof.** A public [trust center](docs/TRUST-CENTER.md) states what leaves your network, who processes
  your data (nobody), what we do not scan and the status of independent assurance, with `security.txt`. Each release now
  carries our own scan of it (summary, SARIF, plain-language page that lists what was left out and what was not
  examined), an OpenVEX file attested to the image, signature bundles for every release file, build provenance and a
  weekly OpenSSF Scorecard run. `docs/security/VERIFY-A-RELEASE.md` has the commands. A proof is not published when the
  advisory database was unreachable, because it would understate vulnerabilities.
- **Regulation packs, MCP governance and developer extras.** Article 14 notification drafts for the EU CRA (drafts only, never
  submitted); an Indian regulation page and report against the CERT-In bill of materials guidelines, RBI, SEBI and the DPDP
  Act and Rules, with "your evidence needed" where a scan cannot show a control; `myelin mcp-guard` and a console page that
  scan MCP tool descriptions for hidden instructions and pin their hashes so a later change is reported; a pull request
  comment with a suggested change and reachability badge; per-team fix rates. SBOMs now include lockfile checksums and a supplier where one is known. A test planner for registered live APIs lists hypotheses for a person to test (nothing is sent to the application), and `docs/EDITIONS.md` explains Community and Enterprise. See `docs/REGULATION-AND-AGENTS.md`.
- **Coverage with every scan.** The console shows, per repository, what the scan examined, what it examined partly and
  why, what did not apply, and the kinds of testing no scan here performs.
- **`myelin quickstart`.** Your first result with a stopwatch: scans a folder, writes an HTML report and prints how long it
  took (8 s from an empty environment in quick mode on the measurement machine; method in the quick start).
- **A governance layer** for regulated, self-hosted teams (`docs/GOVERNANCE-LAYER.md`).
- **Published, reproducible detection benchmark.** `scripts/benchmark/owasp_benchmark.py` scores the SAST engine against
  the OWASP Benchmark for Java (87%) and Python (40% on the half the rules were not tuned on, up from 18%); the full tables,
  weak spots included, are in `docs/ACCURACY.md`. New Python rules: weak randomness, XPath injection, trust boundary,
  more path-traversal sinks, request-handler XSS and ldap3 filters; XXE no longer flags parsers that are safe by default.
- **15-day Enterprise trial that cannot be stretched.** Trial licences must be bound to one installation
  (`--trial --deployment-id`), a clock guard stops the system clock being wound back, and a finished trial locks the
  Enterprise capabilities while the platform keeps working as Community. `scripts/pilot/preflight.py` checks a customer
  installation before a pilot; a pilot guide and a prepared security questionnaire are added.
- **A brighter, more interactive console, and a Release integrity page.** New default theme (light, colourful, with
  hover and entrance effects; the dark theme stays available) in both editions. The new page shows sealed manifests
  with per-target rollout, drift and unauthorised changes, application classification and break-glass reviews, with
  sample data until your pipelines report. Enterprise command centre adds a tile for unauthorised or drifted targets.
- **Release manifest and approvals bound to what ships.** `myelin manifest create|verify` seals the application package,
  database migration and infrastructure code with one hash. Approvals, change requests and the CAB decision are bound to
  the manifest, change window and targets, so a changed release needs new approvals; a replayed or duplicate CAB
  callback is refused. Stages can require a manifest and a change window.
- **Several targets, one change request.** The change request stays open until every declared target is deployed and
  names the target that needs recovery.
- **Drift and unauthorised changes.** `myelin observe` compares what is running with the last approved deployment
  (in sync, drift, unauthorised); `myelin deployed --dir` records a hash of what was deployed. Enterprise alerts on it.
- **Application classification (G0)**, **break-glass release** (time-limited, audited, reviewed afterwards, never waives
  the security evidence), **GitHub settings posture checks** (`myelin github-posture`), a **Wiz importer**, and
  deployment templates for App Service slots, IIS, Service Fabric and database migrations. Database migration 0020.
- **Post-deploy verification and a rollback target.** `myelin deployed --probe URL --watch-seconds N` watches the
  health endpoint and fails the deployment when it stays unhealthy; `myelin last-good` returns the latest healthy
  deployment to roll back to. Deployments record the artifact and what they rolled back to.
- **Signing and verification of artifacts that are not container images.** `myelin artifact register|verify` records the
  SHA-256 and signature (cosign, NuGet, Authenticode, jarsigner, GPG) of zip, NuGet, DACPAC and installer files for the commit
  and blocks a file that was never built by the pipeline or was changed after the build; a stage can require signed artifacts.
- **Database migration checks.** Flyway, Liquibase, SQL Server projects and DACPAC scripts are checked for data
  destruction, broad privileges, passwords in scripts, command execution, weakened controls and table-locking changes.
- **Microsoft Defender for Cloud import.** Alerts (Windows, IIS, App Service, VM, SQL) become runtime findings and
  unhealthy recommendations become cloud-posture findings, through `myelin import`.
- **Enterprise edition: instant pipeline alerts.** Approval needed, release blocked, change request raised or decided,
  deployment failed or rolled back, sent once to Teams, Slack, webhooks or email, with the version to roll back to.
- **Enterprise edition: two-way ticket sync.** The state and assignee of each ticket in Jira, ServiceNow, Azure Boards
  or myRequest are read back onto the finding, by polling or by webhook. A ticket closed while the issue is still present is
  flagged (or reopened with a comment); a closed ticket is never taken as a fix. New ticketing kind `rest` for myRequest
  and any other REST ticketing API.
- **Enterprise edition: SCIM 2.0 user provisioning.** People and groups follow Entra ID or Okta. A person deactivated
  or deleted there is refused at their next request and their console sessions and personal tokens are revoked at once.
  Roles can optionally follow SCIM groups. The SCIM token opens only `/scim/v2` and is kept in the vault.
- **Enterprise edition: AI assistant access (MCP gateway).** The whole platform as Model Context Protocol tools for
  Claude, GitHub Copilot, Cursor and other MCP clients at `/mcp` (Streamable HTTP): 30 tools for findings, triage,
  releases, compliance, cloud, SBOMs and tickets. Off by default, switched on per organisation, Enterprise and
  Sovereign plans only. Each person connects with their own sign-in or personal access token and every call goes through the
  platform API with their permissions; read-only unless the organisation allows changes; approvals, policy changes,
  keys, settings and deletion are never tools; every call audited; secrets scrubbed; rate limited.
- **Enterprise edition: scheduled reports and SLA escalation.** Weekly security digest, SLA breaches, release status
  and new criticals to Microsoft Teams, Slack, webhooks or email on a schedule per time zone, and overdue findings
  escalated level by level. Run by the background worker; preview and send-now in the console.
- Enterprise console section with both pages (added only to Enterprise builds). The Community export excludes the
  `backend/app/enterprise` package and fails if any of it remains.
- **Release gates and approvals for every stage.** A build is promoted through ordered stages (QA, then production,
  or your own) only when its stage rules are met: a security scan of the exact commit with every required check
  completed, the policy decision, open findings by severity, test results and code coverage (quality gate), a live
  application / API test of the previous stage's deployment (DAST with authorised active attack checks), a recorded
  penetration test, and approvals by named roles (never the requester, distinct people, MFA for production,
  approvals expire). The stage gate re-checks everything at deployment time and fails closed. New: `myelin quality`
  (JUnit, Cobertura, JaCoCo, LCOV, coverage.py, Istanbul), `myelin pentest`, `myelin promote`; the **Releases &
  approvals** console page; complete pipelines in `ci-templates/release/` for GitHub Actions, GitLab and Azure
  Pipelines; `docs/RELEASE-GATES.md`. Database migration 0014 (`release_records`, row-level security).
- **Every finding is verified.** Each finding gets a confidence and a verdict (confirmed, likely real, needs review, likely
  false positive) with the checks behind it. "Confirmed" means proven. An optional model review reads the code around
  uncertain findings; it can use a model server inside your network.
- **Function-level reachability.** Dependency vulnerabilities show whether your code calls the vulnerable function, not
  only whether it imports the package, with the file and line of the call.
- **Triage memory.** Repeated false-positive decisions become suggested memories. Once approved, they triage matching new
  findings automatically, but never proven, known-exploited or critical ones.
- **Malicious packages caught before an advisory exists.** Very recent releases, brand-new packages with install scripts,
  and install-time malware behaviour are reported from the release itself.
- **Mobile application security.** A new `mobile` engine checks Android, iOS, Flutter and React Native source, Gradle
  builds and Firebase rules against OWASP MASVS v2 and the Mobile Top 10 (2024), and analyses built APK, AAB and IPA
  files without running them: compiled manifest, signing, provisioning, ATS, embedded secrets and bundled libraries.
- **Privacy and personal data.** A new `privacy` engine builds a personal-data inventory and reports personal data in
  logs, URLs, analytics and AI prompts, unencrypted high-risk identifiers and real-looking personal data committed to the
  repository, mapped to GDPR, the DPDP Act 2023, PCI DSS and HIPAA.
- **Ansible and Pulumi** are now covered by the IaC engine.

### Added
- The organisation details and the product credit moved from the bottom of the sidebar to a page footer.
- **Delete repositories with their whole history** from the repository table, including repositories whose scan
  source was already removed or that were scanned from CI (`POST /api/v1/repos/purge`; typing DELETE confirms).
- **Charts in the executive report**: posture ring, open-risk trend, findings by severity and by engine, and
  introduced vs fixed per day, as inline SVG that prints and saves to PDF exactly as shown.
- Repository form explains Criticality (how it scales the risk score); the Live scan page explains that it is a
  demonstration and how to scan your own repositories online or offline.
- `start-enterprise.ps1` applies the RAT Flea DevSec sign-in theme and name to Keycloak on every start, so existing
  installations (whose realm was imported before the theme existed) get the branded sign-in page without a manual step.
- **Licence database shipped with the engine** (`engine/myelin_engine/data/licences.json.gz`, 47,000 packages across
  10 ecosystems), refreshed weekly by the `licence-data` workflow. Offline scans and the CLI know licences with no
  download; image builds no longer fetch licence data (`--build-arg LICENCE_REFRESH=1` fetches a fresher copy).
- **Faster start on Windows**: `start-enterprise.ps1` downloads the published platform image and builds from source
  only when the image cannot be downloaded or `-Build` is given.
- **Offline licence database** in the advisory pack (`licences.json.gz`): the declared licence of the 5,000 most-used
  packages of NuGet, npm, PyPI, Maven, Go, crates.io, RubyGems, Packagist, Hex and Pub, built from the ecosyste.ms
  package index when the image is built. Offline scans now know licences that manifests such as `.csproj`, Gradle or
  `go.mod` do not declare; online scans ask the registry for the exact version first. Reports show each licence's source.
- **Executive overview as a command centre**: a dark dashboard with a posture-score ring, a plain-language headline,
  threat level, KPI cards with trend sparklines and glowing severity tiles, on every tab.
- **Combined SBOM report**: select several SBOM projects and download one HTML, CSV or CycloneDX report; shared
  components are listed once with the projects that use them. **Delete selected** removes several projects at once.
- **Remove several repositories at once** from the Repositories page, keeping or deleting their findings history
  (`POST /api/v1/repos/sources/bulk-delete`). Deleting data needs typing DELETE; running scans are skipped.
- **Interactive supply-chain risk map**: risk paths by default, severity colours, click to trace a path with a details
  panel, severity filters and search, and a "Fix first" table of the component upgrades that clear the most findings.
- **Executive reports** for Leadership, Security engineering and DevOps (or all three), and a **compliance evidence
  report** with the open findings behind every control, as HTML (print to PDF) or CSV.
- **Rename your organisation** from the console header (tenant administrators; recorded in the audit log). Database
  migration 0012 lets the application role update the tenant name only, under row-level security.
- **New sign-in page** with the sign-in on the left and the product mark on the right, and a matching **Keycloak login
  theme** (`deploy/keycloak/themes/ratflea`; existing installations: `scripts/windows/set-login-theme.ps1`).

### Fixed
- Bars and colours in the executive, compliance and SBOM reports disappeared when printed or saved as PDF.
- Image builds: the licence database is built in its own Docker stage, so changing it (or the engine version) no longer
  invalidates the cached vulnerability pack and forces its 30–40 minute download again.
- Compound licences (`MIT OR Apache-2.0`) are written to CycloneDX SBOMs as an expression rather than a licence id.
- SBOM licence fields such as `Unknown - See URL` were reported as invalid SPDX expressions. Placeholders now count as
  an undeclared licence with its URL; licence URLs and names in words are mapped to SPDX identifiers.
- The offline demo's risk graph matched findings from every repository against the one sample SBOM.
- Enterprise Compose builds the platform image once (in `myelin-api`); `migrate` and `myelin-worker` reuse it. Before,
  `up --build` built it three times in parallel, tripling the offline advisory download.
- The offline advisory pack retries each repository clone up to four times, so a dropped connection during
  `docker compose build` no longer fails the build.

## [1.9.0] - 2026-11-28

### Highlights
- **Every security domain is covered by every testing type, online and offline.** Findings now carry a security
  domain (application, network, data, compute, identity, logging, supply chain), and the enterprise report shows a
  matrix of findings by domain and testing type (SAST, SCA, secrets, IaC, container, DAST). The same checks run with
  the built-in engine when the external scanners are not installed or the machine has no network access.
- **Built-in cloud infrastructure checks for AWS, Azure and Google Cloud** across Terraform, CloudFormation, ARM and
  Bicep, plus Kubernetes network, RBAC and secret checks, with duplicates against the external IaC scanners removed.

### Added
- **Cloud IaC rules (NM-IAC-1xx to 5xx, 128 rules).** Network exposure (open security groups and NSGs, public
  databases, load balancers without TLS, public IPs on VMs), data protection (encryption at rest, public buckets and
  storage, backups, key rotation, TLS minimum versions), compute (IMDSv2, public images, unencrypted disks, serial
  console), identity (wildcard policies, public principals, admin roles, MFA, service account keys) and logging
  (CloudTrail, flow logs, SQL auditing, diagnostic settings, log retention). A built-in parser reads Terraform HCL,
  CloudFormation YAML/JSON with intrinsic functions, ARM JSON and Bicep, with no extra tools.
- **Kubernetes checks**: LoadBalancer services without source ranges (NM-IAC-151), Ingress without TLS (152),
  namespaces without a NetworkPolicy where the repository uses them elsewhere (153), RBAC wildcards, secret readers,
  escalate/bind/impersonate, anonymous bindings and cluster-admin (451–455), Secret objects and credentials in
  ConfigMaps committed to the repository (251, 252).
- **Application and server configuration checks (NM-CFG, 37 rules)**: AndroidManifest and network security config,
  iOS App Transport Security, Spring Boot properties and YAML, ASP.NET web.config, Django settings, php.ini, nginx,
  Apache, sshd, Redis and MongoDB configuration.
- **SAST for more languages**: C and C++ (including use-after-free, double free and allocation-size overflow), Kotlin (including Android), Swift, Scala, Rust and shell scripts, and
  hardening rule packs for Python, JavaScript/TypeScript, Java, C#, Go, PHP and Ruby. The pack now has 181 rules across
  15 languages, each with a test fixture, and regex fallbacks (NM-SAST-048 to 055) when Opengrep is not installed.
- **Secret detection**: 59 credential patterns (up from 15), adding source-control, package-registry, CI/CD, cloud
  (GCP, Azure SAS and connection strings, Alibaba, Tencent, DigitalOcean), secrets-manager, payment, messaging and
  webhook, observability, identity-provider and AI-provider tokens, database connection strings, kubeconfig keys,
  PGP/Age/PuTTY keys and keystore passwords.
- **DAST exposure checks**: exposed sensitive files such as `.git`, `.env` and backups, confirmed by content
  (NM-DAST-040), directory listing (041), GraphQL introspection (042), Host header reflection (043), weak
  Content-Security-Policy (044), and missing Referrer-Policy or Permissions-Policy (045).
- **Container image configuration (NM-CTR-001 to 007)**: running as root, secrets in environment variables, exposed
  administrative ports, no health check, images older than 180 days, SSH or telnet servers installed, and unexpected
  setuid/setgid files.
- **Security-domain matrix** in the enterprise report and a coverage-by-domain table in `docs/WHAT-WE-SCAN.md`.

### Changed
- Remediation steps for the new rule families start with the rule's own fix, followed by guidance for the weakness
  family (exposure, transport security, encryption at rest, least privilege, logging, configuration hardening, memory
  safety, credentials, integrity).
- External IaC findings that duplicate a built-in check on the same file and resource are dropped, so the same issue
  is not reported twice.
- Passive DAST makes about 25 extra GET requests for the exposure checks; it still sends no attack payloads.

### Upgrade notes
- Expect more findings on repositories with cloud IaC, mobile apps, C/C++, Kotlin, Swift, Rust or shell code, and
  server configuration files. Review them before turning on blocking policies for the new rule IDs.

## [1.8.0] - 2026-11-28

### Highlights
- **Every layer of software is scanned, online and offline**: operating systems, native libraries and executables,
  firmware, device drivers, mobile packages, and the databases, middleware and platforms declared in infrastructure
  code, in addition to application dependencies. See `docs/WHAT-WE-SCAN.md` for the full coverage table.
- **The offline advisory pack covers all of it**: Debian, Ubuntu, Alpine, Wolfi, Chainguard, AlmaLinux, Rocky Linux
  (also used for RHEL, CentOS and Oracle Linux) and Amazon Linux package advisories; every NVD CVE with its CPE ranges
  (about 414,000 CVEs across 97,000 products); and the LOLDrivers list of vulnerable and malicious Windows drivers.

### Added
- **Operating-system packages (NM-OS-001, NM-OS-002).** dpkg (including distroless), apk, RPM (SQLite database) and
  opkg databases are read from container images, root filesystems, VM and device images. Matching uses OSV online and
  the pack offline, with each distribution's own version ordering. Findings are grouped the way they are fixed: one
  per source package and fixed version, listing every CVE the update fixes; vulnerabilities without a released fix
  are grouped per package. Distribution releases and kernels past end of life are reported.
- **Built-in container image scanning without Docker or Trivy**: `myelin scan --image image.tar` reads `docker save`,
  `podman save` and OCI archives or layout directories, applies the layers with whiteouts and scans the result.
- **Native libraries and executables (NM-BIN-002).** Version strings of OpenSSL, zlib, curl, SQLite, libpng, expat,
  glibc, OpenSSH, Dropbear, BusyBox, nginx, Apache httpd, PostgreSQL, U-Boot, the Linux kernel and about 20 more are
  read from ELF, PE and Mach-O files and matched by CPE. Go executables give their modules and Go toolchain version;
  Rust executables built with cargo-auditable give their crates.
- **Executable hardening (NM-BIN-001)**: dynamically linked ELF executables without NX, PIE, RELRO or stack protector.
- **Firmware.** Raw images, uImage and TRX files are searched inside their compressed sections (gzip, xz, LZMA,
  zlib); root filesystems are unpacked with unblob, sasquatch or unsquashfs when installed (the images ship
  squashfs-tools) and scanned for packages, binaries, secrets, accounts with empty or weak password hashes
  (NM-FW-001) and telnet at boot (NM-FW-002). When a filesystem cannot be unpacked, the report says so.
- **Drivers**: Windows drivers matched against known vulnerable (NM-DRV-001) and malicious (NM-DRV-002) drivers;
  Linux kernel modules report the kernel they were built for.
- **Mobile packages**: AndroidX/Jetpack versions and native libraries inside .apk, .aab, .aar and .ipa files.
- **Databases, middleware and platforms in infrastructure code**: end of life of managed databases (RDS, Aurora,
  ElastiCache, MemoryDB, Azure Database, Cloud SQL), Kubernetes control planes (EKS, AKS, GKE), function and app
  runtimes (Lambda, Azure Functions and App Service, Cloud Functions), MSK, OpenSearch and Amazon MQ in Terraform,
  CloudFormation and Bicep; known vulnerabilities of database and middleware versions in image tags in Kubernetes,
  Helm, Kustomize, Compose, Terraform and Dockerfiles (NM-IMG-001); Kubernetes API versions that were removed
  (NM-K8S-001).
- **SBOM analysis** reads operating-system packages (`pkg:deb`, `pkg:rpm`, `pkg:apk`) and components identified only
  by CPE (firmware, devices, operating systems), which were skipped before.
- Lifecycle data now covers about 490 products, including managed cloud services.
- `scripts/build_offline_pack.sh` builds the complete pack in one step; `docs/WHAT-WE-SCAN.md` lists every component
  type and its data sources.

### Changed
- The dependency engine is reported as "Software components (SCA)".
- AWS Lambda runtimes are end of life when standard support ends (security patches stop), and the suggested upgrade
  stays in the same language.

### Upgrade notes
- The offline advisory pack in the images grows to about 190 MB. `--build-arg PLATFORM_PACK=0` builds the previous,
  application-only pack (about 110 MB); building the full pack needs about 6 GB of temporary disk for the NVD mirror.
- Scans of container images, root filesystems, firmware and infrastructure code report more findings. Application
  repositories without these see no change.

## [1.7.0] - 2026-11-28

### Highlights
- **Offline scanning is now as complete as online scanning.** The platform and CLI images include an offline advisory
  pack: every reviewed GitHub advisory for ten ecosystems, the OpenSSF list of known malicious packages and the CISA
  Known Exploited Vulnerabilities catalog, checksum-verified. Air-gapped scans, and online scans where OSV cannot be
  reached, match every component against the same data. On six public test applications scanned offline, dependency
  advisories found went from 9 to 672.
- **Every report carries the RAT Flea DevSec logo**: the assessment report cover, the API/live-application report,
  the remediation plan and the SBOM report.

### Added
- **End-of-life detection (NM-EOL-001, NM-EOL-002).** Runtimes, base images and frameworks past end of support, or
  within 180 days of it: Dockerfile and Compose images (including Debian/Ubuntu codenames and Alpine), `.nvmrc`,
  `.python-version`, `global.json`, `TargetFramework`, `go.mod`, `engines`, `setup-*` actions, and libraries such as
  AngularJS, Django, Spring Boot, Vue 2 and log4j 1. Each finding names the supported release to move to. Lifecycle
  data for about 390 products is bundled and refreshed from endoflife.date when online. Uploaded SBOMs get the same
  check.
- **Components copied into the repository** are found and checked like declared dependencies: minified scripts by
  banner or version constant (jQuery, Bootstrap, AngularJS, lodash, Vue, React and about 30 more), jar/war/ear files
  by their Maven metadata (nested libraries included), NuGet and wheel archives, committed `node_modules`,
  `bower_components`, Composer and Go `vendor` folders. The SBOM lists them with CycloneDX evidence.
- **Repository licensing.** Licence texts, SPDX headers and copyright notices in the repository are read. New
  findings: copyleft code copied into the tree (NM-LIC-101), copyleft SPDX headers (NM-LIC-102), dependency licences
  that conflict with the project licence (NM-LIC-103, for example GPL-3.0 in an MIT project or Apache-2.0 in a
  GPL-2.0-only one) and source-available or restricted licences (NM-LIC-104). The report lists the project licence,
  the licence files and the copyright notices for the attribution file.
- **Build files read without Trivy**: .NET projects (`PackageReference`, central package management with
  `Directory.Packages.props`, `$(Property)` versions), Maven `${property}` versions and dependencyManagement, Gradle
  and version catalogs, `pyproject.toml` (PEP 621 and Poetry), `Pipfile`, `Cargo.toml`, `composer.json` and
  `Gemfile`.
- Mitigation steps for end-of-life, licence and copied-component findings in every report and in the remediation
  plan.
- `docs/OFFLINE-ADVISORY-PACK.md`: what is used online and offline, and how to refresh the pack on an air-gapped
  network.

### Changed
- The offline advisory index loads only the ecosystems present in the scanned project (a Python and Java project:
  1.5 s and 170 MB instead of loading everything).
- Maven plugins are no longer listed as dependencies; test and provided scopes are marked optional.
- A dependency whose licence conflicts with the project licence is reported once, as a conflict, instead of also as a
  generic copyleft finding.

### Fixed
- The enterprise Compose file used Alpine 3.20 and OpenBao 2.6, both past end of life; they are now 3.24 and 2.7.3.

### Upgrade notes
- Images are about 110 MB larger because of the advisory pack. Build with `--build-arg ADVISORY_PACK=0` to leave it
  out; set `MYELIN_OSV_EXPORT_DIR` to use a pack mounted from elsewhere.
- Expect more findings after upgrading, mainly dependency advisories in projects without lock files, copied libraries
  and end-of-life runtimes. They are real issues that earlier versions did not see.

## [1.6.1] - 2026-11-28

### Added
- **SBOM analysis.** Upload CycloneDX (JSON or XML) or SPDX JSON files, or a ZIP of them, as one project. Every component
  gets a licence decision and is matched against known vulnerabilities. The result is a separate report (HTML with
  mitigation steps, CSV, merged CycloneDX); it does not add findings to the dashboard.
- **Remediation plan** on the Findings page: the filtered findings grouped into fix items with numbered steps, how to
  verify and every affected location.
- **Repositories: Export all** downloads one ZIP with a CSV of every repository and the latest report of each.
- **Repositories: Remove and delete all data** removes a repository with its findings, scan history, SBOM and reports.
- **Product demo** walks through the real screens of the console (repositories, findings, licences, SBOM analysis,
  pipelines, compliance) with a talk track, on live or sample data.
- The logo turns continuously (paused when the system asks for reduced motion).

### Changed
- Licence governance gives a specific reason per package (licence, category, policy decision), the obligations and the
  action to take; licences missing from the SBOM are looked up in the package registry, including Maven parent POMs.
  The table has fixed column widths, filters by repository/SBOM project, decision and text, and exports to CSV.
- Advisory feed sync (OSV, CISA KEV, EPSS, NVD, GitHub, Red Hat) runs in the API by default, so the Sync buttons work
  without a separate worker. Source cards show never synced / sync running / synced / failed and refresh while a sync runs.
- Large repositories: the archive download waits up to 5 minutes between data (`MYELIN_SCM_READ_TIMEOUT`) and falls
  back to a shallow git clone on a timeout or when the archive is too large; limits raised to 500 MB archives and 3 GB
  extracted (configurable).
- Secrets in test folders are recognised in more layouts (`TestCertificates/`, `Foo.UnitTests/`, `samples/`) and rated
  low; the published Azure Storage and Cosmos DB emulator keys and AWS documentation keys are not reported.

## [1.6.0] - 2026-11-27

### Highlights
- **Renamed to RAT Flea DevSec.** The product name changes in the console, reports, documentation and CLI output.
  Code identifiers are unchanged (`myelin` command, `myelin_engine`, `MYELIN_*` settings, image and chart names, IdP
  app-role names), so existing pipelines and configuration keep working.
- **Much deeper code analysis.** The Java rule pack scores 92% on the OWASP Benchmark v1.2 (true-positive rate minus
  false-positive rate over 2,740 labelled cases; it was 12%). A precision pass removes data flows proven impossible
  (constant conditions, constant `switch`, known collection contents), and algorithms read from `.properties` files
  are resolved before weak-crypto findings are raised.
- **Complete dependency inventory.** Lock files for npm, pnpm, Yarn, Poetry, uv, PDM, Pipenv, Cargo, Go, Composer,
  Bundler, NuGet, Hex, Dart and CocoaPods; transitive resolution for Maven, Gradle and NuGet, and for npm projects without a lock file where
  npm is installed (CLI on a developer machine or CI runner); Grype as a second advisory scanner beside OSV and Trivy.
- **Richer vulnerability intelligence.** NVD CVSS, EPSS percentile, CISA KEV and SSVC, exploit and patch references,
  and verified (manifest and checksum) offline OSV bundles for air-gapped sites.
- **Secrets without the noise.** One finding per leaked credential with every file, line and commit listed; secrets
  only in git history, in tests or in documentation are labelled and rated accordingly; placeholders are dropped.
- **Mitigation steps for every finding** in the console, the CSV/Excel export and the assessment report: numbered fix
  steps, how to verify the fix and a reference.

### Added
- Framework and configuration rules: session cookie flags, hard-coded session and JWT secrets, template auto-escaping
  turned off, MongoDB `$where` injection, log injection, mass assignment, ReDoS, CSRF protection disabled, wildcard
  CORS, unauthenticated-by-default security configuration, TLS verification disabled.
- Java: trust-boundary violation, insecure cookie, weak hash (CWE-328), weak randomness used for cookies, sessions and
  tokens, `Cipher.getInstance("AES")` default mode, LDAP and XPath injection with fully qualified types.
- `myelin gate --results scan.json --require sast,sca,secrets` blocks when a required area is missing or partial.
- CSV export columns `how_to_fix`, `mitigation_steps`, `how_to_verify`, `reference`, `occurrences`, `other_locations`.

### Fixed
- Offline OSV exports: a leftover loader made every offline scan fail; the download test could fill the disk.
- Online advisory tests no longer depend on the order the test suite runs in.

## [1.5.0] - 2026-11-24

### Highlights
- **First open-source release: RAT Flea DevSec Community edition**, licensed under the GNU AGPL-3.0. No licence key is
  needed; every feature in this repository is enabled.
- Fifteen engines from code to cloud to runtime: SCA with reachability, SAST, secrets, IaC, containers, pipeline posture
  (OWASP Top 10 CI/CD risks), licences, DAST / API, AI-BOM, provenance, CSPM, KSPM, CIEM, runtime (Falco, Tetragon)
  and attack paths, in one finding schema with the RAT Flea Risk Score.
- Web console, multi-tenant API (OIDC, MFA, RBAC, PostgreSQL row-level security), VEX and CSAF triage, AutoFix pull
  requests, policy as code, compliance mapping, pipeline templates, Helm chart and a searchable documentation site.

### Upgrade notes
- The product was previously published under another name. Code identifiers are unchanged: the `myelin` command,
  `myelin_engine`, `MYELIN_*` settings and image names.

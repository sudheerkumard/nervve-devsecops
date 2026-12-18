---
description: "Compare the open-source Community edition and the Enterprise edition of RAT Flea DevSec: engines, rules, single sign-on, tenant isolation and approvals."
---

# Community and Enterprise editions

RAT Flea DevSec comes in two editions built from one code base. Both run on your own infrastructure, and neither sends your code
or findings to us.

## Community

Free and open source under the GNU AGPL-3.0.

- Scanning: dependencies, code, secrets, infrastructure as code, CI/CD pipelines, containers, AI and agent configuration.
- SBOM and CBOM export, OpenVEX, SARIF, policy gates and the command line, with a pre-commit hook and CI examples.
- The console, with the findings, triage, coverage and reports you need to run a programme for a team.
- Previews in the console of what Enterprise adds, built on your own scan data, so you can judge them before deciding.

## Enterprise

A licensed edition for organisations that need shared operation across teams.

- Ticket synchronisation, user provisioning, drift alerts, a command centre across repositories and change control.
- Regulation packs and signed release evidence for audits.
- Single sign-on, role-based access, audit trail and retention controls.
- Support from the author.

A 15-day evaluation is included. When it ends without a licence, the Enterprise capabilities lock and everything you scanned
stays readable and exportable; Community keeps working.

## Choosing

| You want | Edition |
|---|---|
| Scan a repository today and read the results | Community |
| Gate pull requests and releases in your own CI | Community |
| One place for many teams, tickets, provisioning and alerts | Enterprise |
| Evidence and regulation reports for an auditor | Enterprise |

The console's **Request Enterprise** form starts a conversation about cost for your size of organisation. Nothing is ordered from
that form.

## Which repository and edition

| Repository | Edition | What it contains |
|---|---|---|
| Public `sudheerkumard/nervve-devsecops` | Community | Open-source scanning, console, CLI, policy gate, SBOM, VEX, connectors, SIEM forwarding and local user management. |
| Private `sudheerkumard/nerve-myelin` | Enterprise master | Everything in Community plus the Enterprise modules: change control, two-way ticket sync, SCIM, event alerts, command centre, business units, MCP gateway and evidence integrity. |

A customer who buys Enterprise receives the Enterprise build from the private repository. The public repository is the Community edition. Do not point an Enterprise customer at the public repository for change control or ticket sync.

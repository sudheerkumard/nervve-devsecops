# The governance layer for self-hosted, regulated teams

RAT Flea DevSec Product designed and developed by Sudheer Kumar · <https://github.com/sudheerkumard/nervve-devsecops>

Scanners tell you what is wrong. A regulated team also has to show that what was released is what was approved, who
accepted the risk, and that nothing changed after sign-off. That is the part we build the product around.

## What you control

- **Where it runs.** On your own servers or cluster, with the data in your own PostgreSQL. It runs with no outbound
  connection, using an advisory pack you import (see the offline advisory pack guide).
- **Your keys.** Signing keys, repository tokens and webhook secrets stay in your vault. They are never returned by the API.
- **Your scanners.** Keep the scanners you already trust and import their results; use ours where you have none.

## What it adds to the pipeline

| Question an auditor asks | What the platform records |
|---|---|
| What exactly was released? | A release manifest: commit, artifacts, SBOM and scan results, hashed together |
| Who approved it, and for what? | Approvals bound to that manifest. A new build needs a new approval |
| Did anything change after approval? | Drift detection compares what runs with what was approved |
| Who overrode a control, and why? | Break-glass with a reason, an expiry and a follow-up |
| Was the change controlled? | Links to your change tickets, kept in step with the findings |
| Is it running, and reachable? | A runtime signal from your clusters marks findings that are deployed and exposed |

The records are in your database and exported on request as a board pack or as evidence for SOC 2, ISO/IEC 27001,
PCI DSS and NIST SSDF reviews. The reports are written to be sent to your own customers.

## Who it is for

Teams that must evidence control, not only find defects: financial services, health, public sector, critical
infrastructure, and software suppliers whose customers send security questionnaires. If you need a hosted scanner with
no setup, other products fit better. If you need to prove how a release was decided, and keep the proof inside your own
walls, this is what it is for.

## Start

Community is free and open source. Enterprise adds the governance pages and controls and has a 15-day trial; the pilot
guide (`docs/enterprise/PILOT-GUIDE.md`) takes about a week.

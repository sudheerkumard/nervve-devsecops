---
description: "How to buy RAT Flea DevSec: Community and Enterprise editions, licensing, support, service levels, and how to get a quote."
---

# Buy, licence and support RAT Flea DevSec

This page explains the packaging in plain terms. It does not publish prices. Every paid engagement is
quoted for your size and needs. Contact the author through the repository or the commercial channel in
your agreement for a quote, a 15-day evaluation, or a security review.

## Editions at a glance

| | Community | Enterprise |
|---|---|---|
| Licence | GNU AGPL-3.0 only | Commercial licence (subscription) |
| Cost | Free | Quoted per organisation and developer count |
| Scan engines and rules | Same engines | Same engines |
| Console, SBOM, SARIF, VEX, policy gate, CLI | Yes | Yes |
| Shared teams, ticketing, provisioning, change control, regulation packs, signed release evidence | No | Yes |
| Built-in email sign-in and local user management | No (single user / API key mode) | Yes |
| Support | Community, best effort | Named support level in the order form |

See [Editions](EDITIONS.md) for the full comparison.

## Why a commercial licence?

The Community edition is open source under AGPL-3.0. Some organisations do not allow AGPL software in
their products or cannot meet the AGPL network-source obligation. A commercial licence removes those
obligations and adds the Enterprise capabilities, support and a signed agreement. If AGPL works for
you, the Community edition is complete for scanning and reporting.

Read the [Commercial licence notice](legal/COMMERCIAL-LICENCE.md),
[Subscription agreement](legal/SUBSCRIPTION-AGREEMENT.md) and
[Data processing addendum](legal/DATA-PROCESSING-ADDENDUM.md).

## Support and service levels

Support levels are named in the order form. Response targets, severity definitions, the hosted-service
availability target and the exclusions are in
[Support and service levels](legal/SUPPORT-AND-SERVICE-LEVELS.md). The Community edition is supported
by the public issue tracker on a best-effort basis.

## Evaluation

An Enterprise installation starts a 15-day evaluation. When it ends without a licence, Enterprise
capabilities lock and all scanned data stays readable and exportable; Community keeps working. The
console **Request Enterprise** page starts a conversation. Nothing is ordered from that page.

## Companion products and services

Alongside RAT Flea DevSec, we also offer:

- **Penetration testing service.** Manual and automated penetration testing with a written report and a free re-test after fixes. Ask through the **Request Enterprise** page or your commercial contact.
- **RAT Flea Cortax.** OT and industrial monitoring and SIEM for operational-technology environments. Ask through the **Request Enterprise** page or your commercial contact.

Both are quoted for your size and scope. Nothing is ordered from the console; the **Request Enterprise** page only starts a conversation.

## What we do not claim yet

We do not hold a SOC 2 or ISO/IEC 27001 report, and no independent penetration test summary is
published. We do not list reference customers or case studies. Read the
[Trust center](TRUST-CENTER.md) for what is and is not certified, and
[Accuracy](ACCURACY.md) for measured detection results and known weak spots.

## Brand and command names

The product is RAT Flea DevSec. Some internal names still use the earlier words `myelin` and `nerve`
(CLI module, Python package, `MYELIN_*` settings, database function names). They are kept so existing
pipelines and installations keep working. New names are being added with aliases:

- The CLI works as both `ratflea` and `myelin`.
- Configuration checks `RATFLEA_*` first, then the matching `MYELIN_*` setting.
- The Python package and database helpers keep their old names until the next major release.

See [Brand and compatibility](BRAND.md) for the migration table.

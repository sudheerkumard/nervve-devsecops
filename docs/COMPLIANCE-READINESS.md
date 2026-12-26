# SOC 2 / ISO 27001 readiness

RAT Flea DevSec scores how ready your estate is against the **SOC 2 Trust Services Criteria** and **ISO/IEC
27001:2022 Annex A** controls the platform bears on, and assembles the evidence for each. This is a **readiness
self-assessment, not a certification** — only an accredited auditor certifies.

```
GET /api/v1/compliance/readiness            # both frameworks
GET /api/v1/compliance/readiness?framework=soc2
```

## What each control gets

- **met** — a bearing engine has run and no open critical/high finding is tagged to the control; it is exercised and clean.
- **partial** — a bearing engine has run but open critical/high findings are tagged to it; gaps remain.
- **gap** — no bearing engine has run; there is no evidence for the control yet.
- **platform** — the platform provides the control (role-based access, MFA, TLS, the hash-chained audit log, monitoring and tenant isolation). Operating evidence is still required for certification.
- **attestation** — the control needs your own evidence (policy, process, physical security) that scanning cannot produce.

Each control carries the evidence held — the findings tagged to it and the platform capability behind it — and a
readiness score per framework (met and platform count as ready, partial as half, attestation excluded from the
denominator).

## How it is honest

A control is never shown as *met* on the strength of a capability the platform merely offers: access, logging and
monitoring controls are reported as **platform** (provided, operating evidence still needed), and anything outside
what scanning can see is **attestation**. The readiness report states plainly that it is a self-assessment and that an
accredited auditor certifies.

## Using it

Run it before an audit to see where the technical controls stand, which controls need your own documentation, and
which open findings are blocking a control. Pair it with the release gates and the audit log, which supply the change-
management and logging evidence auditors ask for.

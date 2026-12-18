# Customer readiness capabilities

RAT Flea DevSec now includes these shared capabilities in both editions:

- Remediation ownership, SLA targets and escalation records: `/api/v1/remediation/*`
- Developer-facing fix snippets and notifications: `/api/v1/developer-feedback/*`
- Supply-chain verification for the running release: `/api/v1/release/*`
- Policy-as-code evaluation and CI gate decisions: `/api/v1/policy/evaluate`
- False-positive feedback and tuning: `/api/v1/false-positives/*`
- Compliance evidence collection and export: `/api/v1/compliance/evidence`

These endpoints work in demo mode and in enterprise mode. They use stored data only.

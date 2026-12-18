# Two-way ticket sync (Enterprise)

Community creates a ticket when a finding appears and closes it when the finding is fixed. Enterprise also **reads the ticket back**: what people do in Jira, ServiceNow, Azure Boards or myRequest shows on the finding.

## What you get

| Event in the ticketing system | What RAT Flea DevSec does |
|---|---|
| State or assignee changes | Mirrored onto the finding (`remote_state`, `assignee`) and shown on the findings page |
| Ticket closed while the issue is still there | Flagged **closed but not fixed** and audited (`ticket.closed_unfixed`). A closed ticket is never taken as a fix; only a clean re-scan resolves a finding |
| Same, with policy `reopen` | The ticket is reopened with a comment saying the issue is still present (at most 3 times) |
| Ticket deleted | Flagged `missing`, audited |
| One ticketing system down | Reported in the run result; the other systems are still read |

## Two ways to receive changes

- **Polling.** The worker reads open tickets every `interval_minutes` (5 to 1440), at most `max_per_run` per run. Nothing to set up in the ticketing system.
- **Webhook.** Faster. `POST /api/v1/enterprise/ticket-sync/integrations/{id}/webhook-secret` returns the hook URL and a secret **once**. Add it to Jira (webhook), Azure DevOps (service hook, "Work item updated") or send a generic JSON body `{"key", "state", "assignee"}`. The secret may arrive as `Authorization: Bearer`, `X-Webhook-Secret`, or an HMAC in `X-Hub-Signature-256`.

## myRequest and other REST systems

Integration kind `myrequest` is a prebuilt preset: default paths `/api/requests` and `/api/requests/{key}`, default field names and default resolve/reopen bodies. Confirm them against your myRequest API and change any value in the form. Integration kind `rest` works with any other ticketing API. You give the base URL, the create, read and update paths (`{key}` is replaced by the ticket number), and the field names to read (dotted paths such as `data.status.name`), plus the bodies to send for resolve and reopen. The credential is `Bearer <token>` or `Header-Name: value`, and is kept in the vault.

## Settings

`GET`/`PUT /api/v1/enterprise/ticket-sync` (permission `settings:manage`): `enabled`, `interval_minutes`, `on_closed_unfixed` (`flag` or `reopen`), `max_per_run`. `POST /api/v1/enterprise/ticket-sync/run` reads now.

Internal hosts are refused unless `MYELIN_ITSM_ALLOW_PRIVATE=1`.

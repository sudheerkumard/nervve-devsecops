# SIEM forwarding (audit trail)

RAT Flea DevSec keeps the hash-chained audit trail in its own database. You can also forward a copy to your SIEM. Forwarding is one-way and read-only from the product's side. A failed delivery never changes a finding, a release decision or an audit record.

## Built-in targets

| Target | What it uses | Credential |
|---|---|---|
| **Azure Monitor** | Logs ingestion API with a data collection rule (DCR). Microsoft Sentinel can query the Log Analytics table. | Entra ID app registration or workload identity: tenant ID, client ID, client secret. The app needs **Monitoring Metrics Publisher** on the DCR. |
| **Splunk** | HTTP Event Collector (HEC). One event per audit record. | HEC token. |
| **Webhook** | Any HTTPS collector that accepts `{"source": "rat-flea-devsec", "events": [...]}`. | Optional header, for example `X-API-Key`. |

## Set up

1. Open **Settings → SIEM** (or call `GET /api/v1/siem`).
2. Add a target. For Azure Monitor give the DCR endpoint, the DCR immutable ID (`dcr-...`) and the stream name (for example `Custom-RatFleaAudit_CL`). For Splunk give the HEC URL. For a webhook give the HTTPS URL and optional header name.
3. Paste the secret once. In enterprise mode it is stored in the vault; only the reference is kept in settings.
4. Save, then **Send test event** (`POST /api/v1/siem/test`).
5. Switch forwarding on and call `POST /api/v1/siem/push` from a scheduled job, or run it from your automation every few minutes. The push sends the newest audit records up to `batch_size` (default 100, maximum 1000).

## Azure Monitor event shape

Each audit record is sent as one row:

```json
{"Time": "2026-12-18T10:00:00+00:00", "Event": "release.promoted", "Actor": "alice@example.com",
 "Detail": "{\"repo\":\"shop\"}", "Source": "rat-flea-devsec"}
```

Create the custom table and DCR first. The DCR stream must accept these fields. The app registration needs permission to publish to that DCR.

## Pull export

If you prefer pull, use `GET /api/v1/audit/export?format=jsonl` or `format=csv` with an auditor or admin key. The same records are available in the console under **Audit log**.

## Limits

- Forwarding sends the audit trail only. Findings, SBOMs and reports stay in RAT Flea DevSec; use the API or exports for those.
- The push endpoint sends the newest records each time. Use a cursor in your scheduler if you need exactly-once delivery.
- Internal SIEM addresses need `MYELIN_ITSM_ALLOW_PRIVATE=1` only for ticketing and change control. SIEM targets must use HTTPS.

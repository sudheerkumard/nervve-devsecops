# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Native SIEM forwarding for the audit trail.

Two built-in targets:
  azure_monitor  Azure Monitor Logs ingestion API (DCR). Sends audit events to a Log Analytics custom table,
                 which Microsoft Sentinel can query. Uses an Entra ID app registration or workload identity.
  splunk         Splunk HTTP Event Collector (HEC). Sends one event per audit record.
  webhook        Any HTTPS collector that accepts {"source": "rat-flea-devsec", "events": [...]}.

The audit trail stays in RAT Flea DevSec. Forwarding is a copy. A failed delivery never changes a finding,
release decision or audit record. Secrets are stored in the vault in enterprise mode and in memory in demo mode.
"""
import json
import uuid
from datetime import datetime, timezone

import httpx

TRANSPORT = None          # test hook: httpx transport
_MEM_SECRETS: dict[str, str] = {}
TARGET_KINDS = ("azure_monitor", "splunk", "webhook")
DEFAULTS = {"enabled": False, "targets": [], "batch_size": 100}


class SiemError(ValueError):
    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


def now():
    return datetime.now(timezone.utc)


def _guard(url):
    """No internal destinations (loopback, link-local, metadata, private). Skipped when a test transport is installed."""
    if TRANSPORT is not None:
        return
    from . import netguard
    try:
        netguard.check(url)
    except netguard.InternalAddress as e:
        raise SiemError(str(e)) from None


def _https(url, field):
    u = (url or "").strip().rstrip("/")
    if not u.startswith("https://") or len(u) > 2000:
        raise SiemError(f"{field} must be an https address")
    _guard(u)
    return u


def config_of(settings: dict | None) -> dict:
    c = (settings or {}).get("siem") or {}
    return {"enabled": bool(c.get("enabled")), "targets": list(c.get("targets") or []),
            "batch_size": int(c.get("batch_size") or DEFAULTS["batch_size"])}


def public(cfg: dict) -> dict:
    out = {**cfg, "targets": [{k: v for k, v in t.items() if k not in ("secret_ref", "secret")} |
                              {"has_secret": bool(t.get("secret_ref") or t.get("secret"))} for t in cfg["targets"]]}
    return out


def validate(body: dict, current: dict, tenant_id, enterprise: bool, store_secret) -> tuple[dict, dict]:
    """Returns (clean config, {target_id: secret value}) without storing secrets."""
    out = {"enabled": bool(body.get("enabled", current.get("enabled", False))),
           "targets": list(current.get("targets") or []),
           "batch_size": int(body.get("batch_size", current.get("batch_size", DEFAULTS["batch_size"])) or DEFAULTS["batch_size"])}
    if not 1 <= out["batch_size"] <= 1000:
        raise SiemError("batch_size must be between 1 and 1000")
    if "targets" in body:
        targets, secrets = [], {}
        for raw in body.get("targets") or []:
            if not isinstance(raw, dict):
                raise SiemError("each target is an object")
            kind = raw.get("kind")
            if kind not in TARGET_KINDS:
                raise SiemError(f"target kind must be one of {', '.join(TARGET_KINDS)}")
            name = str(raw.get("name") or kind).strip()[:120]
            tid = str(raw.get("id") or f"siem-{uuid.uuid4().hex[:10]}")
            t = {"id": tid, "kind": kind, "name": name, "enabled": raw.get("enabled", True) is not False}
            secret = str(raw.get("secret") or "").strip()
            if raw.get("secret_ref"):
                from .connectors.base import ConnectorError, validate_credential_ref
                try:
                    validate_credential_ref(str(raw["secret_ref"]), tenant_id)
                except ConnectorError as e:
                    raise SiemError(str(e)) from None
            if kind == "azure_monitor":
                t["tenant_id"] = str(raw.get("tenant_id") or "").strip()
                t["client_id"] = str(raw.get("client_id") or "").strip()
                t["dcr_endpoint"] = _https(raw.get("dcr_endpoint"), "dcr_endpoint")
                t["dcr_immutable_id"] = str(raw.get("dcr_immutable_id") or "").strip()
                t["stream_name"] = str(raw.get("stream_name") or "Custom-RatFleaAudit_CL").strip()
                if not t["tenant_id"] or not t["client_id"] or not t["dcr_immutable_id"].startswith("dcr-"):
                    raise SiemError("azure_monitor needs tenant_id, client_id and a dcr_immutable_id that starts with dcr-")
                if not secret and not raw.get("secret_ref"):
                    raise SiemError("azure_monitor needs the app client secret (stored in the vault)")
            elif kind == "splunk":
                t["url"] = _https(raw.get("url"), "url")
                t["sourcetype"] = str(raw.get("sourcetype") or "ratflea:audit").strip()[:80]
                if not secret and not raw.get("secret_ref"):
                    raise SiemError("splunk needs the HEC token (stored in the vault)")
            else:
                t["url"] = _https(raw.get("url"), "url")
                t["header"] = str(raw.get("header") or "Authorization").strip()[:80]
                if secret and not raw.get("secret_ref"):
                    t["secret_ref"] = f"vault://secret/myelin/tenants/{tenant_id}/siem/{tid}#secret"
                    secrets[tid] = secret
                elif raw.get("secret_ref"):
                    t["secret_ref"] = str(raw["secret_ref"])
            if kind in ("azure_monitor", "splunk") and secret and not raw.get("secret_ref"):
                t["secret_ref"] = f"vault://secret/myelin/tenants/{tenant_id}/siem/{tid}#secret"
                secrets[tid] = secret
            targets.append(t)
        if len(targets) > 20:
            raise SiemError("at most 20 SIEM targets")
        out["targets"] = targets
        return out, secrets
    return out, {}


def _secret(t: dict, enterprise: bool) -> str:
    ref = t.get("secret_ref")
    if not ref:
        return ""
    if enterprise:
        from . import secrets as sm
        return sm.resolve(ref)
    return _MEM_SECRETS.get(ref, "")


def _event(e: dict) -> dict:
    detail = e.get("detail")
    if isinstance(detail, (dict, list)):
        detail = json.dumps(detail, ensure_ascii=False)
    return {"Time": e.get("ts") or now().isoformat(), "Event": e.get("event") or "", "Actor": e.get("actor") or "",
            "Detail": detail if isinstance(detail, str) else str(detail or ""), "Source": "rat-flea-devsec"}


def _azure_token(t: dict, secret: str) -> str:
    r = (httpx.Client(timeout=20, transport=TRANSPORT) if TRANSPORT else httpx.Client(timeout=20)).post(
        f"https://login.microsoftonline.com/{t['tenant_id']}/oauth2/v2.0/token",
        data={"grant_type": "client_credentials", "client_id": t["client_id"], "client_secret": secret,
              "scope": "https://monitor.azure.com/.default"})
    if r.status_code != 200:
        raise SiemError(f"Azure token request failed ({r.status_code})", 502)
    return r.json()["access_token"]


def send(target: dict, events: list[dict], enterprise: bool) -> int:
    """Send audit events to one target. Returns the number of events sent."""
    if not events:
        return 0
    for u in (target.get("url"), target.get("dcr_endpoint")):
        if u:
            _guard(u)                                     # checked again at send time (DNS can change)
    secret = _secret(target, enterprise)
    client = httpx.Client(timeout=20, transport=TRANSPORT) if TRANSPORT else httpx.Client(timeout=20)
    rows = [_event(e) for e in events]
    kind = target["kind"]
    if kind == "azure_monitor":
        tok = _azure_token(target, secret)
        url = f"{target['dcr_endpoint']}/dataCollectionRules/{target['dcr_immutable_id']}/streams/{target['stream_name']}?api-version=2023-01-01"
        r = client.post(url, json=rows, headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
        if r.status_code >= 300:
            raise SiemError(f"Azure Monitor answered HTTP {r.status_code}: {r.text[:200]}", 502)
        return len(rows)
    if kind == "splunk":
        for row in rows:
            r = client.post(target["url"], json={"event": row, "sourcetype": target.get("sourcetype") or "ratflea:audit"},
                            headers={"Authorization": f"Splunk {secret}", "Content-Type": "application/json"})
            if r.status_code >= 300:
                raise SiemError(f"Splunk HEC answered HTTP {r.status_code}: {r.text[:200]}", 502)
        return len(rows)
    headers = {"Content-Type": "application/json"}
    if secret:
        headers[target.get("header") or "Authorization"] = secret
    r = client.post(target["url"], json={"source": "rat-flea-devsec", "events": rows}, headers=headers)
    if r.status_code >= 300:
        raise SiemError(f"SIEM webhook answered HTTP {r.status_code}: {r.text[:200]}", 502)
    return len(rows)


def push(store, cfg: dict, enterprise: bool, events: list[dict] | None = None, limit: int | None = None) -> dict:
    """Forward audit events to every enabled target. Errors are per target and never stop the others."""
    if not cfg.get("enabled"):
        return {"sent": 0, "targets": [], "errors": []}
    events = list(events if events is not None else (store.audit() or []))
    events = events[:limit or cfg.get("batch_size") or 100]
    out = {"sent": 0, "targets": [], "errors": []}
    for t in cfg.get("targets") or []:
        if not t.get("enabled", True):
            continue
        try:
            n = send(t, events, enterprise)
            out["sent"] += n
            out["targets"].append({"id": t["id"], "name": t["name"], "sent": n})
        except Exception as e:  # noqa: BLE001 - forwarding never breaks the platform
            out["errors"].append(f"{t.get('name') or t.get('id')}: {e}")
    return out


def register(app, M):
    """Register the SIEM settings and push endpoints. Called from main.py."""
    from fastapi import Depends, HTTPException, Request
    from starlette.concurrency import run_in_threadpool

    ctx = M.ctx

    def tenant_of(store):
        return getattr(store, "tid", None) or M.DEMO_TENANT

    def store_secret(tenant_id, target_id, value):
        ref = f"vault://secret/myelin/tenants/{tenant_id}/siem/{target_id}#secret"
        if M.ENTERPRISE:
            from . import secrets as sm
            if not sm.vault_available():
                raise HTTPException(400, "a secret vault (VAULT_ADDR) is required to hold the SIEM secret")
            sm.store(ref, value)
        else:
            _MEM_SECRETS[ref] = value
        return ref

    def view(store):
        return public(config_of(store.tenant_settings()))

    @app.get("/api/v1/siem")
    def get_siem(c=Depends(ctx("settings:manage"))):
        return view(c.store)

    @app.put("/api/v1/siem")
    async def put_siem(request: Request, c=Depends(ctx("settings:manage"))):
        body = await request.json()
        if not isinstance(body, dict):
            raise HTTPException(400, "send a JSON object")

        def work():
            cur = config_of(c.store.tenant_settings())
            try:
                clean, secrets = validate(body, cur, tenant_of(c.store), M.ENTERPRISE, store_secret)
            except SiemError as e:
                raise HTTPException(e.status, str(e)) from None
            for tid, value in secrets.items():
                ref = store_secret(tenant_of(c.store), tid, value)
                for t in clean["targets"]:
                    if t["id"] == tid:
                        t["secret_ref"] = ref
            c.store.update_tenant_settings("siem", clean, c.p.actor, "siem.settings")
            return view(c.store)
        return await run_in_threadpool(work)

    @app.post("/api/v1/siem/test")
    def test_siem(c=Depends(ctx("settings:manage"))):
        cfg = config_of(c.store.tenant_settings())
        if not cfg["targets"]:
            raise HTTPException(400, "add a SIEM target first")
        ev = [{"ts": now().isoformat(), "event": "siem.test", "actor": c.p.actor, "detail": {"text": "RAT Flea DevSec SIEM test event"}}]
        res = push(c.store, {**cfg, "enabled": True}, M.ENTERPRISE, events=ev)
        c.store.audit_event("siem.tested", c.p.actor, {"sent": res["sent"], "errors": len(res["errors"])})
        return res

    @app.post("/api/v1/siem/push")
    def push_siem(c=Depends(ctx("settings:manage"))):
        cfg = config_of(c.store.tenant_settings())
        if not cfg["enabled"]:
            raise HTTPException(400, "SIEM forwarding is switched off")
        res = push(c.store, cfg, M.ENTERPRISE)
        c.store.audit_event("siem.pushed", c.p.actor, {"sent": res["sent"], "errors": len(res["errors"])})
        return res

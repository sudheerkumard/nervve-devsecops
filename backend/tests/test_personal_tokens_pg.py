# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Personal access tokens: act as the person, never more than they hold, revocable by them and by an admin."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tests.pg import needs_pg  # noqa: E402
from tests.test_enterprise import H, ent  # noqa: E402,F401

pytestmark = needs_pg


def _bearer(tok):
    return {"Authorization": "Bearer " + tok}


def test_personal_token_acts_as_the_person(ent):  # noqa: F811
    c = ent["c"]
    r = c.post("/api/v1/me/tokens", json={"name": "claude desktop", "days": 30}, headers=H(ent, sub="pat-alice"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token"].startswith("nm_") and body["kind"] == "personal" and body["roles"] == ["security_lead"]
    assert "secret_hash" not in body
    me = c.get("/api/tenant", headers=_bearer(body["token"])).json()["you"]
    assert me["method"] == "personal_token" and me["roles"] == ["security_lead"] and me["mfa"] is False
    # the audit log names the person, not a service key
    c.post("/api/scans", json={"repo": "pat-repo", "branch": "main", "commit": "a1", "findings": []}, headers=_bearer(body["token"]))
    ev = c.get("/api/audit", headers=H(ent)).json()
    rows = ev if isinstance(ev, list) else ev.get("items", ev.get("events", []))
    assert any("pat-alice@acme.test" in str(x) for x in rows)
    # listing shows only my tokens, without secrets
    mine = c.get("/api/v1/me/tokens", headers=H(ent, sub="pat-alice")).json()["tokens"]
    assert [t["id"] for t in mine] == [body["id"]] and mine[0]["state"] == "active"
    assert c.get("/api/v1/me/tokens", headers=H(ent, sub="pat-bob")).json()["tokens"] == []


def test_token_cannot_exceed_or_create_tokens(ent):  # noqa: F811
    c = ent["c"]
    assert c.post("/api/v1/me/tokens", json={"name": "x", "roles": ["tenant_admin"]}, headers=H(ent, sub="pat-carol")).status_code == 400
    tok = c.post("/api/v1/me/tokens", json={"name": "narrow", "roles": ["viewer"]},
                 headers=H(ent, sub="pat-carol", roles=["myelin-security-lead", "myelin-viewer"])).json()["token"]
    assert c.get("/api/tenant", headers=_bearer(tok)).json()["you"]["roles"] == ["viewer"]
    # a token cannot mint more tokens
    assert c.post("/api/v1/me/tokens", json={"name": "chain"}, headers=_bearer(tok)).status_code == 403
    assert c.post("/api/v1/me/tokens", json={"name": "long", "days": 400}, headers=H(ent, sub="pat-carol")).status_code == 422


def test_losing_a_role_disables_the_token(ent):  # noqa: F811
    c = ent["c"]
    tok = c.post("/api/v1/me/tokens", json={"name": "t"}, headers=H(ent, sub="pat-dan")).json()["token"]
    assert c.get("/api/tenant", headers=_bearer(tok)).status_code == 200
    from sqlalchemy import select
    from app.db.models import User
    from app.db.session import tenant_tx
    with tenant_tx(ent["urls"]["app"], ent["acme"]) as s:
        u = s.scalars(select(User).where(User.subject == "pat-dan")).first()
        u.roles = ["viewer"]                     # what the next sign-in records after the IdP drops the role
    assert c.get("/api/tenant", headers=_bearer(tok)).status_code == 403


def test_revoke_by_owner_and_admin(ent):  # noqa: F811
    c = ent["c"]
    a = c.post("/api/v1/me/tokens", json={"name": "a"}, headers=H(ent, sub="pat-erin")).json()
    b = c.post("/api/v1/me/tokens", json={"name": "b"}, headers=H(ent, sub="pat-erin")).json()
    assert c.delete(f"/api/v1/me/tokens/{a['id']}", headers=H(ent, sub="pat-frank")).status_code == 404   # not yours
    assert c.delete(f"/api/v1/me/tokens/{a['id']}", headers=H(ent, sub="pat-erin")).json()["state"] == "revoked"
    assert c.get("/api/tenant", headers=_bearer(a["token"])).status_code == 401
    admin = H(ent, roles=["myelin-tenant-admin"], sub="pat-admin")
    keys = c.get("/api/v1/api-keys", headers=admin).json()["keys"]
    assert any(k["id"] == b["id"] and k["owner"] == "pat-erin@acme.test" for k in keys)
    assert c.get("/api/v1/api-keys", headers=H(ent)).status_code == 403
    assert c.delete(f"/api/v1/api-keys/{b['id']}", headers=admin).json()["state"] == "revoked"
    assert c.get("/api/tenant", headers=_bearer(b["token"])).status_code == 401
    # other tenants never see or touch these
    assert c.get("/api/v1/api-keys", headers=H(ent, tenant="globex", roles=["myelin-tenant-admin"])).json()["keys"] == [] or \
        all(k["id"] not in (a["id"], b["id"]) for k in c.get("/api/v1/api-keys", headers=H(ent, tenant="globex", roles=["myelin-tenant-admin"])).json()["keys"])

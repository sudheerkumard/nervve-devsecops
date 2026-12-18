# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Administration of built-in local accounts: list, invite, change role, disable/enable, resend
invite or reset link, and the workspace MFA policy. OIDC users are listed read-only because their
identity is managed by the provider.

All routes require users:manage (list/change) or settings:manage (policy). Tenant row-level security
applies through tenant_tx; only local accounts in the caller's tenant can be changed.
"""
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from ..db.models import Tenant, TenantFeatureSetting, User
from ..db.session import tenant_tx
from ..evidence.audit import append as audit_append
from . import local
from .rbac import Principal

ALLOWED_ROLES = set(local.USER_ROLES)


class InviteIn(BaseModel):
    email: str
    name: str = ""
    role: str = "viewer"


class UserPatchIn(BaseModel):
    roles: list[str] | None = None
    disabled: bool | None = None


class PolicyIn(BaseModel):
    require_mfa: bool


def _view(u: User) -> dict:
    return {"id": str(u.id), "issuer": u.issuer, "subject": u.subject, "email": u.email or "",
            "name": u.display_name or "", "roles": list(u.roles or []),
            "local": u.issuer == "local", "invited": u.issuer == "local" and not u.password_hash,
            "mfa_enabled": bool(u.mfa_enabled), "email_verified": bool(u.email_verified),
            "disabled": bool(u.disabled),
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None}


def _policy(s, tenant_id) -> dict:
    t = s.get(Tenant, tenant_id)
    require_mfa = bool((t.settings or {}).get("require_mfa")) if t else False
    fs = s.get(TenantFeatureSetting, (tenant_id, "require_mfa"))
    if fs is not None:
        require_mfa = bool(fs.value)
    return {"require_mfa": require_mfa}


def router(auth, principal_for, db_url):
    r = APIRouter(prefix="/api/v1", tags=["users"])

    def _org(s, tenant_id) -> str:
        t = s.get(Tenant, tenant_id)
        return (t.name if t else "") or ""

    @r.get("/users")
    def list_users(request: Request):
        p = principal_for(request, "users:manage")
        with tenant_tx(db_url, p.tenant_id) as s:
            users = s.scalars(select(User).order_by(User.email)).all()
            return {"users": [_view(u) for u in users], "policy": _policy(s, p.tenant_id),
                    "roles": sorted(ALLOWED_ROLES)}

    @r.post("/users/invite", status_code=201)
    def invite_user(body: InviteIn, request: Request):
        p = principal_for(request, "users:manage")
        if not auth.s.local_auth_enabled:
            raise HTTPException(404, "built-in local accounts are disabled on this installation")
        email = body.email.strip().lower()
        name = body.name.strip() or email
        if "@" not in email or len(email) > 320:
            raise HTTPException(422, "Enter a valid work email")
        if len(name) < 2 or len(name) > 200:
            raise HTTPException(422, "Full name must be 2 to 200 characters")
        if body.role not in ALLOWED_ROLES:
            raise HTTPException(422, "Choose a role: " + ", ".join(sorted(ALLOWED_ROLES)))
        try:
            with tenant_tx(db_url, p.tenant_id) as s:
                exists = s.scalars(select(User).where(User.issuer == "local", User.subject == email)).first()
                if exists:
                    raise HTTPException(409, "A local account with that email already exists in this workspace")
                u = User(tenant_id=p.tenant_id, issuer="local", subject=email, email=email, display_name=name,
                         roles=[body.role], password_hash=None, mfa_enabled=False, email_verified=False, disabled=False)
                s.add(u)
                s.flush()
                token = auth._create_local_token(s, p.tenant_id, u.id, "invite", local.INVITE_TTL)
                org = _org(s, p.tenant_id)
                audit_append(s, p.tenant_id, p.actor, "user.invited", {"email": email, "role": body.role})
                out = _view(u)
        except IntegrityError:
            raise HTTPException(409, "A local account with that email already exists in this workspace") from None
        sent = auth._send_local_link(email, org, f"{auth.s.public_url}/?invite_token={token}", "invite")
        return {"user": out, "invite_sent": sent}

    @r.post("/users/{user_id}/invite")
    def resend_invite(user_id: str, request: Request):
        p = principal_for(request, "users:manage")
        if not auth.s.local_auth_enabled:
            raise HTTPException(404, "built-in local accounts are disabled on this installation")
        with tenant_tx(db_url, p.tenant_id) as s:
            u = s.get(User, _uuid(user_id))
            if u is None:
                raise HTTPException(404, "User not found")
            if u.issuer != "local":
                raise HTTPException(400, "This account is managed by your identity provider")
            if u.password_hash:
                raise HTTPException(409, "This user has already set a password. Send a password reset link instead.")
            token = auth._create_local_token(s, p.tenant_id, u.id, "invite", local.INVITE_TTL)
            org, email = _org(s, p.tenant_id), u.email or u.subject
            audit_append(s, p.tenant_id, p.actor, "user.invite_resent", {"email": email})
        sent = auth._send_local_link(email, org, f"{auth.s.public_url}/?invite_token={token}", "invite")
        return {"invite_sent": sent, "notice": "Invitation sent." if sent else "Email delivery is not configured; no mail was sent."}

    @r.post("/users/{user_id}/reset")
    def send_reset(user_id: str, request: Request):
        p = principal_for(request, "users:manage")
        if not auth.s.local_auth_enabled:
            raise HTTPException(404, "built-in local accounts are disabled on this installation")
        with tenant_tx(db_url, p.tenant_id) as s:
            u = s.get(User, _uuid(user_id))
            if u is None:
                raise HTTPException(404, "User not found")
            if u.issuer != "local":
                raise HTTPException(400, "This account is managed by your identity provider")
            if not u.password_hash:
                raise HTTPException(409, "This user has not accepted the invitation yet. Resend the invitation instead.")
            token = auth._create_local_token(s, p.tenant_id, u.id, "reset", local.RESET_TTL)
            org, email = _org(s, p.tenant_id), u.email or u.subject
            audit_append(s, p.tenant_id, p.actor, "user.password_reset_sent", {"email": email})
        sent = auth._send_local_link(email, org, f"{auth.s.public_url}/?reset_token={token}", "reset")
        return {"sent": sent, "notice": "Reset link sent." if sent else "Email delivery is not configured; no mail was sent."}

    @r.patch("/users/{user_id}")
    def update_user(user_id: str, body: UserPatchIn, request: Request):
        p = principal_for(request, "users:manage")
        uid = _uuid(user_id)
        with tenant_tx(db_url, p.tenant_id) as s:
            u = s.get(User, uid)
            if u is None:
                raise HTTPException(404, "User not found")
            if u.issuer != "local":
                raise HTTPException(400, "This account is managed by your identity provider")
            is_self = p.issuer == "local" and p.subject == u.subject
            if body.disabled is True and is_self:
                raise HTTPException(400, "You cannot disable your own account")
            old_roles = set(u.roles or [])
            changed = False
            if body.roles is not None:
                roles = sorted(set(body.roles))
                if not roles:
                    raise HTTPException(422, "At least one role is required")
                bad = [x for x in roles if x not in ALLOWED_ROLES]
                if bad:
                    raise HTTPException(422, "Unknown role: " + ", ".join(bad))
                if is_self and "tenant_admin" not in roles:
                    admins = [x for x in s.scalars(select(User)).all()
                              if x.id != u.id and not x.disabled and "tenant_admin" in (x.roles or [])]
                    if not admins:
                        raise HTTPException(400, "You are the last workspace administrator; keep the tenant_admin role")
                if set(roles) != old_roles:
                    u.roles = roles
                    changed = True
            if body.disabled is not None and bool(u.disabled) != body.disabled:
                if body.disabled and "tenant_admin" in old_roles:
                    admins = [x for x in s.scalars(select(User)).all()
                              if x.id != u.id and not x.disabled and "tenant_admin" in (x.roles or [])]
                    if not admins:
                        raise HTTPException(400, "You cannot disable the last workspace administrator")
                u.disabled = body.disabled
                changed = True
            if changed:
                principal = Principal(tenant_id=u.tenant_id, subject=u.subject, issuer="local",
                                      roles=frozenset(old_roles), email=u.email or "", name=u.display_name or "")
                auth._revoke_local_sessions(s, principal)
                audit_append(s, p.tenant_id, p.actor, "user.updated",
                             {"email": u.email or u.subject, "roles": sorted(u.roles or []), "disabled": bool(u.disabled)})
            return {"user": _view(u), "changed": changed,
                    "notice": "Saved." if changed else "No change."}

    @r.get("/security/policy")
    def get_policy(request: Request):
        p = principal_for(request, "users:manage")
        with tenant_tx(db_url, p.tenant_id) as s:
            return _policy(s, p.tenant_id)

    @r.put("/security/policy")
    def set_policy(body: PolicyIn, request: Request):
        p = principal_for(request, "settings:manage")
        with tenant_tx(db_url, p.tenant_id) as s:
            fs = s.get(TenantFeatureSetting, (p.tenant_id, "require_mfa"))
            if fs is None:
                s.add(TenantFeatureSetting(tenant_id=p.tenant_id, key="require_mfa", value=body.require_mfa,
                                           updated_by=p.actor))
            else:
                fs.value, fs.updated_by, fs.updated_at = body.require_mfa, p.actor, datetime.now(timezone.utc)
            audit_append(s, p.tenant_id, p.actor, "security.policy_changed", {"require_mfa": body.require_mfa})
        return {"require_mfa": body.require_mfa, "notice": "Security policy saved."}

    return r


def _uuid(value: str):
    import uuid
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        raise HTTPException(404, "User not found") from None

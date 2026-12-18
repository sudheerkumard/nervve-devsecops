# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Request authentication for enterprise mode.

Accepted credentials, in order:
  1. Authorization: Bearer <JWT>   — access token from a trusted IdP (API clients, automation with OIDC)
  2. Authorization: Bearer nm_...  — tenant API key (CI pipelines, integrations); X-API-Key also accepted
  3. __Host-myelin_session cookie  — console session (BFF: tokens never reach the browser)
Unsafe methods with a session cookie must also carry X-CSRF-Token matching the session's CSRF token.

Console login uses the Authorization Code flow with PKCE (S256), state and nonce, as a confidential client.
"""
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from .. import secrets as sm
from ..db.models import ApiKey, User, WebSession
from ..db.session import (lookup_api_key_tenant, lookup_session_tenant, resolve_tenant_binding, system_tx,
                          tenant_tx)
from . import apikeys, local
from .crypto import b64u, consteq, decrypt, derive_key, encrypt, hmac_sha256, random_token, sign_state, verify_state
from .oidc import AuthError, IdP, TokenVerifier, load_idps
from .rbac import ROLES, Principal

import logging
log = logging.getLogger("myelin.auth")

SESSION_COOKIE, CSRF_COOKIE, STATE_COOKIE = "__Host-myelin_session", "__Host-myelin_csrf", "__Host-myelin_oidc"
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


class LocalLoginIn(BaseModel):
    email: str
    password: str
    totp_code: str | None = None
    tenant_slug: str | None = None


class LocalRegisterIn(BaseModel):
    email: str
    password: str
    name: str
    tenant_name: str


class MfaCodeIn(BaseModel):
    code: str


class MfaDisableIn(BaseModel):
    password: str
    code: str


class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str


class AuthService:
    def __init__(self, settings, http: httpx.Client | None = None, jwks=None):
        self.s = settings
        self.db = sm.resolve(settings.database_url, allow_plain=True)
        master = sm.resolve(settings.session_secret_ref).encode()
        self.k_session, self.k_state, self.k_refresh = (derive_key(master, p) for p in ("session", "state", "refresh"))
        self.pepper = sm.resolve(settings.api_key_pepper_ref).encode()
        self.idps: dict[str, IdP] = load_idps(settings.idp_config)
        self.by_name = {i.name: i for i in self.idps.values()}
        self.verifier = TokenVerifier(self.idps, lambda iss, v: resolve_tenant_binding(self.db, iss, v), jwks)
        self.http = http or httpx.Client(timeout=10)
        self.post_auth: list = []          # Enterprise hooks: fn(principal) -> principal, or raises AuthError

    def add_post_auth(self, fn) -> None:
        self.post_auth.append(fn)

    def revoke_person(self, tenant_id, email: str = "", subject: str = "") -> dict:
        """Cut off everything a person holds: console sessions and personal tokens. Used when the identity
        provider deprovisions them (SCIM). Service keys belong to no person and are left alone."""
        email = (email or "").strip().lower()
        now = datetime.now(timezone.utc)
        out = {"sessions": 0, "tokens": 0}
        if not email and not subject:
            return out
        with tenant_tx(self.db, tenant_id) as s:
            for ws in s.scalars(select(WebSession).where(WebSession.revoked.is_(False))).all():
                c = ws.claims or {}
                if (email and (c.get("email") or "").strip().lower() == email) or (subject and c.get("sub") == subject):
                    ws.revoked = True
                    out["sessions"] += 1
            q = select(ApiKey).where(ApiKey.kind == "personal", ApiKey.revoked_at.is_(None))
            for r in s.scalars(q).all():
                if (email and (r.owner_email or "").strip().lower() == email) or (subject and r.owner_subject == subject):
                    r.revoked_at = now
                    out["tokens"] += 1
        return out

    # ------------------------------------------------------------------ request authentication
    def authenticate(self, request: Request) -> Principal:
        p = self._authenticate(request)
        try:
            for fn in self.post_auth:
                p = fn(p)
        except AuthError as e:
            raise HTTPException(e.status, str(e)) from None
        return p

    def _authenticate(self, request: Request) -> Principal:
        authz = request.headers.get("authorization", "")
        bearer = authz[7:].strip() if authz.lower().startswith("bearer ") else ""
        key = bearer if bearer.startswith("nm_") else request.headers.get("x-api-key", "")
        try:
            if bearer and not bearer.startswith("nm_"):
                return self.verifier.verify(bearer)[0]
            if key:
                return self._api_key(key)
            sid = request.cookies.get(SESSION_COOKIE)
            if sid:
                return self._session(request, sid)
        except AuthError as e:
            headers = {"WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="mfa"'} if e.step_up else {}
            raise HTTPException(e.status, str(e), headers=headers) from None
        raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})

    def _api_key(self, key: str) -> Principal:
        parsed = apikeys.parse(key)
        if not parsed:
            raise AuthError("malformed API key")
        key_id, secret = parsed
        tenant = lookup_api_key_tenant(self.db, key_id)
        if not tenant:
            raise AuthError("invalid API key")
        with tenant_tx(self.db, tenant) as s:
            row = s.get(ApiKey, key_id)
            if not row or not apikeys.verify(self.pepper, secret, row.secret_hash):
                raise AuthError("invalid API key")
            row.last_used_at = datetime.now(timezone.utc)
            if row.kind == "personal":
                # Acts as the person who created it, never with more than they hold today: the user record is
                # refreshed at every sign-in, so a person who loses a role loses it on their tokens too.
                u = s.scalars(select(User).where(User.issuer == row.owner_issuer, User.subject == row.owner_subject)).first()
                if not u:
                    raise AuthError("invalid API key")
                roles = frozenset(row.roles) & frozenset(u.roles or [])
                if not roles:
                    raise AuthError("this token's owner no longer holds its roles", 403)
                return Principal(tenant_id=tenant, subject=row.owner_subject, issuer=row.owner_issuer, roles=roles,
                                 email=u.email or row.owner_email or "", name=u.display_name or "",
                                 method="personal_token", mfa=False)
            return Principal(tenant_id=tenant, subject=f"apikey:{key_id}", issuer="myelin", roles=frozenset(row.roles),
                             name=row.name, method="api_key", mfa=False)

    def _session(self, request: Request, sid: str) -> Principal:
        h = hmac_sha256(self.k_session, sid)
        tenant = lookup_session_tenant(self.db, h)
        if not tenant:
            raise AuthError("session expired")
        now = datetime.now(timezone.utc)
        with tenant_tx(self.db, tenant) as s:
            ws = s.get(WebSession, h)
            if not ws or ws.revoked or ws.absolute_expiry < now or ws.last_seen_at + timedelta(minutes=self.s.session_idle_minutes) < now:
                if ws:
                    ws.revoked = True
                raise AuthError("session expired")
            if request.method in UNSAFE:
                sent = request.headers.get("x-csrf-token", "")
                if not sent or not consteq(hmac_sha256(self.k_session, "csrf:" + sent), ws.csrf_hash):
                    raise AuthError("CSRF token missing or invalid", 403)
            ws.last_seen_at = now
            c = ws.claims
            return Principal(tenant_id=tenant, subject=c["sub"], issuer=c["iss"], roles=frozenset(c.get("roles", [])),
                             email=c.get("email", ""), name=c.get("name", ""), method="session", mfa=c.get("mfa", False))

    # ------------------------------------------------------------------ API keys
    def create_api_key(self, p: Principal, name: str, roles: list[str], days: int = 90) -> str:
        full, key_id, secret = apikeys.generate()
        with tenant_tx(self.db, p.tenant_id) as s:
            s.add(ApiKey(id=key_id, tenant_id=p.tenant_id, name=name, secret_hash=apikeys.hash_secret(self.pepper, secret),
                         roles=roles, created_by=p.actor, expires_at=apikeys.default_expiry(days)))
        return full

    # ------------------------------------------------------------------ personal access tokens
    PERSONAL_MAX_DAYS = 365

    def create_personal_token(self, p: Principal, name: str, roles: list[str] | None, days: int = 90) -> tuple[str, dict]:
        """Issue a token that acts as the signed-in person. Only a real sign-in may create one (not another token),
        and its roles are a subset of the person's own."""
        if p.method not in {"session", "oidc"}:
            raise AuthError("personal access tokens can only be created by a signed-in person", 403)
        mine = set(p.roles)
        want = set(roles) if roles else mine
        if not want or not want <= mine:
            raise AuthError("a token cannot hold roles you do not have", 400)
        days = max(1, min(int(days), self.PERSONAL_MAX_DAYS))
        full, key_id, secret = apikeys.generate()
        with tenant_tx(self.db, p.tenant_id) as s:
            u = s.scalars(select(User).where(User.issuer == p.issuer, User.subject == p.subject)).first()
            if not u:                                              # first contact through an IdP bearer token
                u = User(tenant_id=p.tenant_id, issuer=p.issuer, subject=p.subject)
                s.add(u)
            u.email, u.display_name, u.roles = p.email, p.name, sorted(p.roles)     # fresh from this sign-in
            row = ApiKey(id=key_id, tenant_id=p.tenant_id, name=name, secret_hash=apikeys.hash_secret(self.pepper, secret),
                         roles=sorted(want), created_by=p.actor, expires_at=apikeys.default_expiry(days), kind="personal",
                         owner_issuer=p.issuer, owner_subject=p.subject, owner_email=p.email or None)
            s.add(row)
            s.flush()
            return full, _token_view(row)

    def list_tokens(self, p: Principal, everyone: bool = False) -> list[dict]:
        with tenant_tx(self.db, p.tenant_id) as s:
            q = select(ApiKey).order_by(ApiKey.created_at.desc())
            if not everyone:
                q = q.where(ApiKey.kind == "personal", ApiKey.owner_issuer == p.issuer, ApiKey.owner_subject == p.subject)
            return [_token_view(r) for r in s.scalars(q).all()]

    def revoke_token(self, p: Principal, key_id: str, any_owner: bool = False) -> dict | None:
        with tenant_tx(self.db, p.tenant_id) as s:
            r = s.get(ApiKey, key_id)
            if not r or (not any_owner and (r.kind != "personal" or r.owner_issuer != p.issuer or r.owner_subject != p.subject)):
                return None
            if not r.revoked_at:
                r.revoked_at = datetime.now(timezone.utc)
            return _token_view(r)

    # ------------------------------------------------------------------ console sessions (BFF)
    def _issue_session(self, principal: Principal, response, refresh_token: str | None = None) -> None:
        """Create a server-side web session and set the session + CSRF cookies (BFF)."""
        from ..evidence.audit import append as audit_append
        sid, csrf = random_token(), random_token()
        now = datetime.now(timezone.utc)
        with tenant_tx(self.db, principal.tenant_id) as s:
            u = s.scalars(select(User).where(User.issuer == principal.issuer, User.subject == principal.subject)).first()
            if not u:
                u = User(tenant_id=principal.tenant_id, issuer=principal.issuer, subject=principal.subject)
                s.add(u)
            u.email, u.display_name, u.roles, u.last_login_at = principal.email, principal.name, sorted(principal.roles), now
            s.flush()
            s.add(WebSession(id_hash=hmac_sha256(self.k_session, sid), tenant_id=principal.tenant_id, user_id=u.id,
                             claims={"sub": principal.subject, "iss": principal.issuer, "email": principal.email,
                                     "name": principal.name, "roles": sorted(principal.roles), "mfa": principal.mfa},
                             csrf_hash=hmac_sha256(self.k_session, "csrf:" + csrf),
                             refresh_token_enc=encrypt(self.k_refresh, refresh_token, str(principal.tenant_id)) if refresh_token else None,
                             absolute_expiry=now + timedelta(hours=self.s.session_absolute_hours)))
            try:
                audit_append(s, principal.tenant_id, principal.actor, "auth.login",
                             {"method": principal.method, "issuer": principal.issuer, "mfa": principal.mfa})
            except Exception:                                # audit must never block a valid sign-in
                pass
        secure = self.s.cookie_secure
        response.set_cookie(SESSION_COOKIE, sid, httponly=True, secure=secure, samesite="lax", path="/",
                            max_age=self.s.session_absolute_hours * 3600)
        response.set_cookie(CSRF_COOKIE, csrf, httponly=False, secure=secure, samesite="strict", path="/",
                            max_age=self.s.session_absolute_hours * 3600)

    def _revoke_local_sessions(self, s, principal: Principal) -> None:
        for ws in s.scalars(select(WebSession).where(WebSession.revoked.is_(False))).all():
            c = ws.claims or {}
            if c.get("sub") == principal.subject and c.get("iss") == "local":
                ws.revoked = True

    # ------------------------------------------------------------------ console login (BFF)
    def router(self) -> APIRouter:
        r = APIRouter(prefix="/auth", tags=["auth"])
        secure = self.s.cookie_secure

        @r.get("/providers")
        def providers():
            return [{"name": i.name, "type": i.type, "display_name": getattr(i, "display_name", "") or f"Sign in with {i.name}"}
                    for i in self.by_name.values()]

        @r.get("/login")
        def login(idp: str, return_to: str = "/"):
            prov = self.by_name.get(idp)
            if not prov:
                raise HTTPException(404, "unknown identity provider")
            if not return_to.startswith("/") or return_to.startswith("//"):
                return_to = "/"                                   # no open redirects
            verifier, state, nonce = random_token(48), random_token(), random_token()
            challenge = b64u(__import__("hashlib").sha256(verifier.encode()).digest())
            disc = self.verifier.jwks.discovery(prov)
            params = {"response_type": "code", "client_id": prov.client_id, "redirect_uri": self.s.public_url + "/auth/callback",
                      "scope": prov.scopes, "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
            if prov.require_mfa and prov.acr_values:
                params["acr_values"] = prov.acr_values[0]      # primary value; IdPs reject unknown acr strings
            resp = RedirectResponse(disc["authorization_endpoint"] + "?" + urlencode(params), 302)
            resp.set_cookie(STATE_COOKIE, sign_state(self.k_state, {"s": state, "n": nonce, "v": verifier, "i": prov.issuer, "r": return_to}, 600),
                            httponly=True, secure=secure, samesite="lax", path="/", max_age=600)
            return resp

        @r.get("/callback")
        def callback(request: Request, code: str = "", state: str = "", error: str = ""):
            """Browser-facing: failures render a readable page (with the same HTTP status), not raw JSON."""
            try:
                return _callback(request, code, state, error)
            except HTTPException as e:
                return _login_problem(e.status_code, str(e.detail))

        def _login_problem(status: int, detail: str):
            import html as _h
            low = detail.lower()
            if "invalid_client" in low or "unauthorized_client" in low or "client credentials" in low:
                hint = ("The platform's client secret does not match the one stored in the identity provider. On the evaluation "
                        "stack, run scripts\\windows\\start-enterprise.ps1 again (it re-synchronises the secret); otherwise ask your administrator.")
            elif "not provisioned" in low:
                hint = ("Your account names an organisation that does not exist on this platform yet. Create it first, for example "
                        "on the evaluation stack: scripts\\windows\\new-tenant.ps1 -Slug <organisation> -Name \"<display name>\" "
                        "(or myelin admin tenant-create), then sign in again. See the first-time setup guide in the documentation.")
            elif "tenant" in low:
                hint = ("Your account is not linked to an organisation. In Keycloak (realm 'myelin') open Users, select the user named "
                        "in the reason below, set the field 'RAT Flea DevSec tenant' to an existing organisation (for example acme "
                        "or globex), assign a role such as myelin-tenant-admin, save, then sign in again. On the evaluation stack, "
                        "scripts\\windows\\new-tenant.ps1 -User <username> does this for you. With another identity provider, ask "
                        "your administrator to add the tenant claim.")
            elif "multi-factor" in low or "insufficient" in low:
                hint = "Multi-factor authentication is required. Sign in again and complete the second step."
            elif "invalid_grant" in low or "expired" in low or "again" in low:
                hint = "The sign-in took too long or was opened in another tab. Please start again."
            else:
                hint = "Sign-in could not be completed."
            page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign-in problem · RAT Flea DevSec</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#070b12;
font-family:Arial,sans-serif;color:#e6edf6}}.c{{width:min(440px,92vw);background:#0f1622;border:1px solid #1f2a3a;border-radius:16px;padding:30px}}
h1{{font-size:22px;margin:0 0 10px}}p{{color:#9fb0c3;line-height:1.5}}code{{color:#7fd8cc;font-size:12px}}a{{display:inline-block;margin-top:14px;
background:#1d4ed8;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none}}</style></head><body><div class="c">
<h1>We couldn't sign you in</h1><p>{_h.escape(hint)}</p><p><code>Reason: {_h.escape(detail)} (HTTP {status})</code></p>
<a href="/">Back to sign-in</a></div></body></html>"""
            from fastapi.responses import HTMLResponse
            resp = HTMLResponse(page, status_code=status, headers={"Cache-Control": "no-store"})
            resp.delete_cookie(STATE_COOKIE, path="/", secure=secure, httponly=True, samesite="lax")
            return resp

        def _callback(request: Request, code: str, state: str, error: str):
            st = verify_state(self.k_state, request.cookies.get(STATE_COOKIE, ""))
            if error or not st or not consteq(st["s"], state) or not code:
                raise HTTPException(400, "login failed or expired; start again")
            prov = self.idps[st["i"]]
            disc = self.verifier.jwks.discovery(prov)
            secret = sm.resolve(prov.client_secret_ref) if prov.client_secret_ref else None
            tok = self.http.post(disc["token_endpoint"], data={"grant_type": "authorization_code", "code": code,
                                 "redirect_uri": self.s.public_url + "/auth/callback", "code_verifier": st["v"], "client_id": prov.client_id},
                                 auth=(prov.client_id, secret) if secret else None)
            if tok.status_code != 200:
                try:                                          # IdP error codes are safe to show; never echo secrets
                    e = tok.json()
                    why = f"{e.get('error', '')}: {e.get('error_description', '')}".strip(": ")[:200]
                except ValueError:
                    why = ""
                log.warning("token exchange failed idp=%s status=%s error=%s", prov.name, tok.status_code, why)
                raise HTTPException(401, f"token exchange failed (identity provider said: {why or tok.status_code})")
            tj = tok.json()
            try:
                principal, claims = self.verifier.verify(tj["id_token"], nonce=st["n"])
            except AuthError as e:
                raise HTTPException(e.status, str(e)) from None
            resp = RedirectResponse(st["r"], 302)
            resp.delete_cookie(STATE_COOKIE, path="/", secure=secure, httponly=True, samesite="lax")
            self._issue_session(principal, resp, tj.get("refresh_token"))
            return resp

        @r.post("/logout")
        def logout(request: Request):
            p = self.authenticate(request)              # also enforces CSRF
            sid = request.cookies.get(SESSION_COOKIE, "")
            end_session = None
            if sid:
                with tenant_tx(self.db, p.tenant_id) as s:
                    ws = s.get(WebSession, hmac_sha256(self.k_session, sid))
                    if ws:
                        ws.revoked, ws.refresh_token_enc = True, None
                prov = self.idps.get(p.issuer)
                if prov:
                    try:
                        ep = self.verifier.jwks.discovery(prov).get("end_session_endpoint")
                    except Exception:                       # IdP unreachable: local logout still completes
                        ep = None
                    if ep:                                   # also end the IdP's single sign-on session
                        from urllib.parse import urlencode
                        end_session = ep + "?" + urlencode({"client_id": prov.client_id,
                                                             "post_logout_redirect_uri": (self.s.public_url or "").rstrip("/") + "/"})
            resp = JSONResponse({"logged_out": True, "end_session_endpoint": end_session})
            # __Host- cookies are only replaced/removed when the deletion carries the same Secure/path attributes
            resp.delete_cookie(SESSION_COOKIE, path="/", secure=secure, httponly=True, samesite="lax")
            resp.delete_cookie(CSRF_COOKIE, path="/", secure=secure, httponly=False, samesite="strict")
            return resp

        @r.get("/me")
        def me(request: Request):
            p = self.authenticate(request)
            return {"tenant_id": str(p.tenant_id), "subject": p.subject, "email": p.email, "name": p.name,
                    "roles": sorted(p.roles), "permissions": sorted(p.permissions), "method": p.method, "mfa": p.mfa}

        # ------------------------------------------------------------ built-in local accounts (email + password)
        @r.get("/local/config")
        def local_config():
            return {"enabled": bool(self.s.local_auth_enabled),
                    "registration": bool(self.s.local_auth_enabled and self.s.allow_registration)}

        @r.post("/local/login")
        def local_login(body: LocalLoginIn, request: Request):
            if not self.s.local_auth_enabled:
                raise HTTPException(404, "local sign-in is not enabled")
            ip = request.client.host if request.client else "unknown"
            if not local.rate_allow(f"login-ip:{ip}", 30, 300) or not local.rate_allow(
                    f"login-account:{body.email.strip().lower()}:{ip}", 10, 300):
                raise HTTPException(429, "Too many sign-in attempts. Try again later.")
            email = body.email.strip().lower()
            with system_tx(self.db) as s:
                rows = [dict(r._mapping) for r in s.execute(text(
                    "SELECT user_id, tenant_id, tenant_slug, display_name, roles, password_hash, mfa_enabled, mfa_secret_enc "
                    "FROM myelin_local_accounts(:e)"), {"e": email}).all()]
            slug = (body.tenant_slug or "").strip().lower()
            if slug:
                rows = [row for row in rows if (row["tenant_slug"] or "").lower() == slug]
            matched = next((row for row in rows if local.verify_password(body.password, row["password_hash"] or "")), None)
            if matched is None:
                local.hash_password(body.password)               # equalise work for unknown accounts
                raise HTTPException(401, "Invalid email, password, tenant, or MFA code")
            if matched["mfa_enabled"]:
                if not body.totp_code:
                    raise HTTPException(401, "MFA code required", headers={"X-MFA-Required": "true"})
                secret = local.decrypt_mfa_secret(self.k_refresh, matched["mfa_secret_enc"], str(matched["user_id"]))
                if not local.verify_totp(secret or "", body.totp_code):
                    raise HTTPException(401, "Invalid email, password, tenant, or MFA code")
            roles = frozenset(r for r in (matched["roles"] or []) if r in ROLES)
            if not roles:
                raise HTTPException(403, "This account has no RAT Flea DevSec role. Ask an administrator to assign one.")
            principal = Principal(tenant_id=matched["tenant_id"], subject=email, issuer="local", roles=roles,
                                  email=email, name=matched["display_name"] or email, method="local",
                                  mfa=bool(matched["mfa_enabled"]))
            resp = JSONResponse({"ok": True, "tenant_id": str(principal.tenant_id), "subject": principal.subject,
                                 "email": principal.email, "name": principal.name, "roles": sorted(roles),
                                 "permissions": sorted(principal.permissions), "method": "local", "mfa": principal.mfa})
            self._issue_session(principal, resp)
            return resp

        @r.post("/local/register", status_code=201)
        def local_register(body: LocalRegisterIn, request: Request):
            if not self.s.local_auth_enabled or not self.s.allow_registration:
                raise HTTPException(403, "Self-registration is disabled on this installation")
            ip = request.client.host if request.client else "unknown"
            if not local.rate_allow(f"register:{ip}", 5, 3600):
                raise HTTPException(429, "Too many registration attempts. Try again later.")
            email = body.email.strip().lower()
            name = body.name.strip()
            tenant_name = body.tenant_name.strip()
            if "@" not in email or len(email) > 320:
                raise HTTPException(422, "Enter a valid work email")
            if len(name) < 2 or len(tenant_name) < 2:
                raise HTTPException(422, "Full name and organisation must be at least 2 characters")
            problem = local.password_problem(body.password)
            if problem:
                raise HTTPException(422, problem)
            slug = local.slugify_tenant(tenant_name)
            pwd_hash = local.hash_password(body.password)
            try:
                with system_tx(self.db) as s:
                    ids = s.execute(text("SELECT myelin_local_register(:e, :n, :h, :sl, :tn) AS r"),
                                    {"e": email, "n": name, "h": pwd_hash, "sl": slug, "tn": tenant_name}).scalar_one()
            except IntegrityError:
                raise HTTPException(409, "That organisation name is already registered. Choose another name or sign in.") from None
            tenant_id, user_id = uuid.UUID(str(ids["tenant_id"])), uuid.UUID(str(ids["user_id"]))
            from ..evidence.audit import append as audit_append
            with tenant_tx(self.db, tenant_id) as s:
                audit_append(s, tenant_id, email, "tenant.created", {"slug": slug, "name": tenant_name})
                audit_append(s, tenant_id, email, "user.registered", {"role": "tenant_admin", "user_id": str(user_id)})
            principal = Principal(tenant_id=tenant_id, subject=email, issuer="local", roles=frozenset({"tenant_admin"}),
                                  email=email, name=name, method="local", mfa=False)
            resp = JSONResponse({"ok": True, "tenant_id": str(tenant_id), "subject": email, "email": email,
                                 "name": name, "roles": ["tenant_admin"], "permissions": sorted(principal.permissions),
                                 "method": "local", "mfa": False}, status_code=201)
            self._issue_session(principal, resp)
            return resp

        def _local_account(request: Request) -> Principal:
            p = self.authenticate(request)
            if p.issuer != "local":
                raise HTTPException(403, "This action is only available for built-in local accounts")
            return p

        def _local_user(s, p: Principal) -> User:
            u = s.scalars(select(User).where(User.issuer == "local", User.subject == p.subject)).first()
            if u is None:
                raise HTTPException(404, "Local account not found")
            return u

        @r.post("/local/mfa/setup")
        def local_mfa_setup(request: Request):
            if not self.s.local_auth_enabled:
                raise HTTPException(404, "local sign-in is not enabled")
            p = _local_account(request)
            with tenant_tx(self.db, p.tenant_id) as s:
                u = _local_user(s, p)
                if u.mfa_enabled:
                    raise HTTPException(409, "MFA is already enabled")
                secret = local.new_totp_secret()
                u.mfa_secret_enc = local.encrypt_mfa_secret(self.k_refresh, secret, str(u.id))
            return {"secret": secret, "otpauth_uri": local.totp_uri(secret, p.email),
                    "notice": "Add the secret to an authenticator app, then confirm with a code."}

        @r.post("/local/mfa/enable")
        def local_mfa_enable(body: MfaCodeIn, request: Request):
            p = _local_account(request)
            with tenant_tx(self.db, p.tenant_id) as s:
                u = _local_user(s, p)
                if u.mfa_enabled:
                    raise HTTPException(409, "MFA is already enabled")
                secret = local.decrypt_mfa_secret(self.k_refresh, u.mfa_secret_enc, str(u.id))
                if not secret or not local.verify_totp(secret, body.code):
                    raise HTTPException(400, "Invalid MFA code")
                u.mfa_enabled = True
            return {"mfa_enabled": True}

        @r.post("/local/mfa/disable")
        def local_mfa_disable(body: MfaDisableIn, request: Request):
            p = _local_account(request)
            with tenant_tx(self.db, p.tenant_id) as s:
                u = _local_user(s, p)
                if not u.mfa_enabled:
                    raise HTTPException(400, "MFA is not enabled")
                secret = local.decrypt_mfa_secret(self.k_refresh, u.mfa_secret_enc, str(u.id))
                if not local.verify_password(body.password, u.password_hash or "") or not local.verify_totp(secret or "", body.code):
                    raise HTTPException(400, "Password or MFA code is invalid")
                u.mfa_enabled, u.mfa_secret_enc = False, None
                self._revoke_local_sessions(s, p)
            return {"mfa_enabled": False, "notice": "All sessions were revoked. Sign in again."}

        @r.post("/local/change-password")
        def local_change_password(body: PasswordChangeIn, request: Request):
            p = _local_account(request)
            problem = local.password_problem(body.new_password)
            if problem:
                raise HTTPException(422, problem)
            with tenant_tx(self.db, p.tenant_id) as s:
                u = _local_user(s, p)
                if not local.verify_password(body.current_password, u.password_hash or ""):
                    raise HTTPException(400, "Current password is invalid")
                u.password_hash = local.hash_password(body.new_password)
                self._revoke_local_sessions(s, p)
            return {"changed": True, "notice": "All sessions were revoked. Sign in again."}

        return r

    def refresh_token(self, p: Principal, ws: WebSession) -> str | None:
        return decrypt(self.k_refresh, ws.refresh_token_enc, str(p.tenant_id)) if ws.refresh_token_enc else None


def demo_principal(tenant_id: uuid.UUID, admin: bool) -> Principal:
    return Principal(tenant_id=tenant_id, subject="demo", issuer="demo", method="demo", mfa=False,
                     roles=frozenset({"tenant_admin"} if admin else {"viewer"}))


def _token_view(r: ApiKey) -> dict:
    """What a token looks like in lists: never the secret or its hash."""
    now = datetime.now(timezone.utc)
    state = "revoked" if r.revoked_at else ("expired" if r.expires_at and r.expires_at <= now else "active")
    iso = lambda d: d.isoformat() if d else None  # noqa: E731
    return {"id": r.id, "name": r.name, "kind": r.kind or "service", "roles": list(r.roles or []),
            "owner": r.owner_email or r.owner_subject or None, "created_by": r.created_by,
            "created_at": iso(r.created_at), "expires_at": iso(r.expires_at), "last_used_at": iso(r.last_used_at),
            "revoked_at": iso(r.revoked_at), "state": state}

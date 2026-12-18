# RAT Flea DevSec — Identity and access

*NM-ARC-001 · Enterprise Architecture & Deployment Pack · Version 1.1 · 13 November 2026 · Customer confidential*

## 4. Identity and access

### 4.1 Console sign-in (OIDC, PKCE, MFA)

The console uses the backend-for-frontend pattern: the browser never holds tokens. The API performs the OpenID Connect authorisation-code flow as a confidential client and issues an opaque, server-side session.

**Console sign-in with MFA step-up** ([PNG](diagrams/06-auth-sequence.png))

```mermaid
sequenceDiagram
  autonumber
  actor U as User
  participant B as Browser
  participant M as RAT Flea API (BFF)
  participant I as IdP
  participant DB as PostgreSQL
  U->>B: open console
  B->>M: GET /auth/login?idp=corp
  M->>M: create state, nonce, PKCE verifier (signed, 10 min)
  M-->>B: 302 to IdP (code_challenge S256, acr_values=mfa)
  B->>I: authenticate (password + OTP / WebAuthn)
  I-->>B: 302 /auth/callback?code&state
  B->>M: GET /auth/callback
  M->>M: verify signed state
  M->>I: POST token (client secret + code_verifier)
  I-->>M: ID token, refresh token
  M->>M: verify signature (JWKS), iss, aud, exp, nonce, MFA (acr/amr)
  M->>DB: resolve tenant binding (issuer, tenant claim)
  M->>DB: store session (token hash, encrypted refresh token)
  M-->>B: __Host-myelin_session (HttpOnly) + __Host-myelin_csrf
  Note over B,M: state-changing calls send X-CSRF-Token · idle 30 min · absolute 12 h
```

### 4.1a Built-in email sign-in (no identity provider needed)

RAT Flea DevSec also offers a simple built-in sign-in, the same pattern as RAT Flea Pentest. It works beside
OIDC/Keycloak, so you can use it for evaluation, small teams, or when Keycloak is not wanted.

- **Create a workspace:** on the sign-in page choose **Create a workspace**. The first user becomes the owner
  (`tenant_admin`) of a new organisation. The password needs 12+ characters and 3 of: lower case, upper case,
  digits, symbols.
- **Sign in:** email and password. A tenant slug is optional and is needed only when the same email exists in
  more than one organisation.
- **Sessions:** the same server-side session, HttpOnly cookie, CSRF token, idle/absolute timeout and audit log as
  OIDC sign-in (`auth.login` is written to the audit chain).
- **MFA (TOTP, optional):** `POST /auth/local/mfa/setup` returns a secret and `otpauth://` URI for an
authenticator app, `POST /auth/local/mfa/enable` confirms with a 6-digit code, `POST /auth/local/mfa/disable`
  turns it off. When enabled, sign-in answers 401 with `X-MFA-Required: true` until the code is supplied.
- **Account:** `POST /auth/local/change-password` changes the password and revokes every session of that user.
- **Controls:** `MYELIN_LOCAL_AUTH=0` disables built-in sign-in (SSO only). `MYELIN_ALLOW_REGISTRATION=0` stops
  self-service workspace creation while keeping email sign-in for existing local accounts.
- **Roles:** new owners can change roles of local users only through the database/IdP today; role administration
  in the console is unchanged.

Local accounts use issuer `local` in the `users` table. Passwords are stored as PBKDF2-SHA256 hashes (310,000
iterations, per-user salt); TOTP secrets are AES-256-GCM encrypted with a key derived from the session secret.
Migration `0021` adds the columns and two `SECURITY DEFINER` functions for sign-in lookup and workspace creation.

### 4.2 Token verification

- Issuer allow-list: only issuers configured in identity-providers.yaml are accepted; keys are fetched from each issuer's discovery document over HTTPS and cached, with refresh on an unknown key id.
- Algorithm allow-list: RS256/384/512, PS256/384/512, ES256/384/512, EdDSA. alg=none and HMAC algorithms are rejected (prevents key-confusion attacks).
- Claims: signature, iss, aud (and azp when present), exp, nbf, iat with 60-second leeway and a maximum token age.
- MFA: required by default. Satisfied by an acr value or amr method the provider preset recognises. Otherwise the API answers 401 with WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="mfa" (RFC 9470), so clients can re-authenticate with MFA.
- Tenant: read from the provider's tenant claim and mapped through a server-side (issuer, value) binding. A token from a trusted issuer cannot select an arbitrary tenant, and headers or query parameters are never consulted.

### 4.3 Supported identity providers

| Provider | Preset | Tenant claim | Roles from | MFA signal |
|---|---|---|---|---|
| Keycloak (bundled) | keycloak | tenant | realm_access.roles, client roles | acr mfa / amr otp, webauthn |
| Microsoft Entra ID | entra | tid | roles (app roles) | amr mfa (Conditional Access) |
| Okta | okta | myelin_tenant | groups | acr 2FA / amr mfa, otp, hwk |
| Auth0 | auth0 | namespaced claim | namespaced roles claim | acr multi-factor / amr mfa |
| PingFederate / PingOne | ping | myelin_tenant | groups | acr MFA / amr mfa, otp |
| Google Workspace | google | hd | groups | amr mfa |
| Any OIDC provider | generic | configurable | configurable | configurable acr / amr |
| SAML 2.0 IdPs (ADFS, Shibboleth, etc.) | keycloak | via brokering | mapped in Keycloak | per IdP policy |

Every preset value can be overridden per provider. Several providers can be active at once, for example Entra ID for employees and Keycloak for contractors, each bound to its tenant.

### 4.4 Roles and permissions

| Permission | viewer | developer | auditor | security_lead | tenant_admin | integration |
|---|---|---|---|---|---|---|
| findings:read | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| findings:fix |  | ✓ |  | ✓ | ✓ |  |
| findings:triage |  |  |  | ✓ | ✓ |  |
| scans:write / scans:run |  |  |  | ✓ | ✓ | write |
| policies:read | ✓ | ✓ | ✓ | ✓ | ✓ |  |
| policies:write |  |  |  | ✓ | ✓ |  |
| connectors:read |  |  | ✓ | ✓ | ✓ |  |
| connectors:manage |  |  |  |  | ✓ |  |
| evidence:read / review |  |  | ✓ | ✓ | ✓ |  |
| evidence:collect |  |  |  | ✓ | ✓ | ✓ |
| audit:read |  |  | ✓ | ✓ | ✓ |  |
| users / apikeys / settings:manage |  |  |  |  | ✓ |  |

IdP roles or groups are mapped to RAT Flea roles in configuration; unknown roles grant nothing. Permissions are checked on every route.

### 4.5 API keys for pipelines and integrations

- Format nm_<id>_<secret>; only an HMAC-SHA256 of the secret (with a server-side pepper) is stored.
- Issued per tenant by a tenant administrator (POST /api/v1/api-keys), default expiry 90 days, revocable, last-used time recorded.
- Cannot carry the tenant_admin role; CI keys use the narrow integration role (upload scans, collect evidence, read findings).

### 4.6 Sessions

| Control | Setting |
|---|---|
| Cookie | __Host-myelin_session: HttpOnly, Secure, SameSite=Lax, Path=/, no Domain |
| CSRF | Double-submit token (__Host-myelin_csrf + X-CSRF-Token header) on every state-changing request |
| Storage | Server side; only a SHA-256 of the session token is stored; refresh token AES-256-GCM encrypted with the tenant id as associated data |
| Lifetime | Idle 30 minutes, absolute 12 hours (configurable); logout revokes server side |
| Open redirect | return_to accepts only same-origin relative paths |

### Sign-in page theme

The enterprise stack ships a RAT Flea DevSec theme for the Keycloak sign-in pages
(`deploy/keycloak/themes/ratflea`, mounted by `docker-compose.enterprise.yml`). It changes styling only: login, MFA,
password reset and error pages keep Keycloak's own templates. New installations get it from the realm import. Keycloak
imports the realm only once, so an existing installation turns it on with one command:

```powershell
.\scripts\windows\set-login-theme.ps1          # Windows
sh scripts/ops/set-login-theme.sh             # Linux / macOS
```

Or in the Keycloak admin console: **Realm settings → Themes → Login theme → ratflea → Save**.


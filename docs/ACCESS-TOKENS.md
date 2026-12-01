# Personal access tokens

A personal access token lets a person use RAT Flea DevSec from the command line, a script or an AI assistant
without signing in each time. It is created once, pasted once, and then works in the background.

## What a token is allowed to do

- **It acts as you.** Every action made with it is in the audit log under your name and email.
- **Never more than your role.** By default it has your roles; you may narrow it (for example to `viewer`). If the
  identity provider later removes one of your roles, the token loses it at your next sign-in; if none remain, it stops
  working.
- **No chains.** A token cannot create another token.
- **Human-only decisions stay human.** Production release approvals, evidence signing and other steps that need
  multi-factor sign-in are refused for tokens — they need you in the console.
- **It expires.** 90 days by default, at most 365. Only a hash of the secret is stored; the token is shown once.

## Create, use, revoke

1. Console → **Governance → Access tokens** → name it (for example "Claude desktop" or "laptop CLI"), pick how long
   it is valid, **Create token**, copy it.
2. Paste it where the tool asks, sent as `Authorization: Bearer <token>`.
3. Revoke it on the same page when you no longer need it. Administrators see and revoke every key and token in the
   organisation.

API: `GET/POST /api/v1/me/tokens`, `DELETE /api/v1/me/tokens/{id}` (creating needs a real sign-in, not another
token); administrators `GET /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}`. Service keys for CI
(`POST /api/v1/api-keys`, role `integration`) are separate and are not tied to a person.

Database migration 0016 adds the owner columns to `api_keys`; existing keys remain service keys.

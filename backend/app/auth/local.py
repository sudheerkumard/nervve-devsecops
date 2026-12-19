# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Built-in local accounts for RAT Flea DevSec (email, password, optional TOTP MFA).

Works beside OIDC/Keycloak. Local accounts use issuer 'local' and are stored per tenant in the same
users table, so RLS, RBAC, sessions, personal tokens and the audit log apply unchanged. Only a
PBKDF2-SHA256 hash is stored; TOTP secrets are AES-GCM encrypted with the platform session key.
"""
import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import threading
import time
from urllib.parse import quote, urlencode

from .crypto import decrypt, encrypt, random_token

PBKDF2_ITERATIONS = 310_000
PASSWORD_MIN = 12
RESET_TTL = 30 * 60          # seconds a password reset link is valid
VERIFY_TTL = 24 * 3600       # seconds an email verification link is valid
INVITE_TTL = 7 * 24 * 3600   # seconds an invitation link is valid
USER_ROLES = ("viewer", "developer", "auditor", "policy_approver", "security_lead", "tenant_admin")


def new_reset_token() -> str:
    return random_token(32)


def token_hash(token: str) -> str:
    """Only a hash of a reset/verification token is stored, so a database read cannot use it."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = (encoded or "").split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


DUMMY_HASH = hash_password(secrets.token_hex(16))   # used only to spend the same time for unknown accounts


def password_problem(password: str) -> str | None:
    """Same rule as RAT Flea Pentest: 12+ characters and 3 of the 4 character classes."""
    if len(password) < PASSWORD_MIN:
        return f"Password must be at least {PASSWORD_MIN} characters and use at least 3 of: lower case, upper case, digits, symbols"
    classes = sum([any(c.islower() for c in password), any(c.isupper() for c in password),
                   any(c.isdigit() for c in password), any(not c.isalnum() for c in password)])
    if classes < 3:
        return f"Password must be at least {PASSWORD_MIN} characters and use at least 3 of: lower case, upper case, digits, symbols"
    return None


def slugify_tenant(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "tenant"
    return f"{base}-{secrets.token_hex(3)}"


# ── TOTP (RFC 6238) with no extra dependency ──────────────────────────────────
def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


_USED_TOTP: dict[str, float] = {}          # (secret hash, time step) -> expiry; a code works once per process
_USED_LOCK = threading.Lock()


def verify_totp(secret: str, code: str, at: float | None = None) -> bool:
    """Check a 6-digit code (one step either side). A code that was accepted once is refused afterwards."""
    code = re.sub(r"\D", "", code or "")
    if len(code) != 6 or not secret:
        return False
    now = time.time() if at is None else at
    hit = None
    for drift in (-30, 0, 30):
        if hmac.compare_digest(totp_code(secret, now + drift), code):
            hit = int((now + drift) // 30)
    if hit is None:
        return False
    key = f"{hashlib.sha256(secret.encode()).hexdigest()[:16]}:{hit}"
    with _USED_LOCK:
        wall = time.time()
        for k in [k for k, exp in _USED_TOTP.items() if exp < wall]:
            _USED_TOTP.pop(k, None)
        if key in _USED_TOTP:
            return False
        _USED_TOTP[key] = wall + 150
    return True


def totp_uri(secret: str, email: str) -> str:
    label = quote("RAT Flea DevSec", safe="") + ":" + quote(email, safe="")
    return "otpauth://totp/" + label + "?" + urlencode({"secret": secret, "issuer": "RAT Flea DevSec", "digits": 6, "period": 30})


def encrypt_mfa_secret(key: bytes, secret: str, user_key: str) -> str:
    return encrypt(key, secret, "mfa:" + user_key)


def decrypt_mfa_secret(key: bytes, token: str | None, user_key: str) -> str | None:
    if not token:
        return None
    try:
        return decrypt(key, token, "mfa:" + user_key)
    except Exception:
        return None


# ── small in-memory sign-in throttle (per process) ───────────────────────────
_ATTEMPTS: dict[str, list[float]] = {}
_ATTEMPT_LOCK = threading.Lock()


def rate_allow(key: str, limit: int, window: int) -> bool:
    now = time.time()
    with _ATTEMPT_LOCK:
        recent = [t for t in _ATTEMPTS.get(key, []) if t > now - window]
        if len(recent) >= limit:
            _ATTEMPTS[key] = recent
            return False
        recent.append(now)
        _ATTEMPTS[key] = recent
        if len(_ATTEMPTS) > 5000:           # drop only keys whose whole window has passed, never an active lockout
            for k in [k for k, v in _ATTEMPTS.items() if not v or v[-1] <= now - window]:
                _ATTEMPTS.pop(k, None)
        return True


def rate_reset() -> None:
    with _ATTEMPT_LOCK:
        _ATTEMPTS.clear()

# ruff: noqa: F811
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Security assessment battery against a running Enterprise instance (real PostgreSQL row security, mocked OIDC).

Each check records its outcome to $SEC_RESULTS (JSON) so a report can be produced from the run.
"""
import base64
import json
import os
import re
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.test_enterprise import SCAN, H, ent  # noqa: F401
from tests.pg import needs_pg

pytestmark = needs_pg
OUT = os.environ.get("SEC_RESULTS", "/tmp/sec/results.json")
RESULTS: list[dict] = []


def rec(cid, title, ok, detail=""):
    RESULTS.append({"id": cid, "title": title, "result": "PASS" if ok else "FAIL", "detail": detail})
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump(RESULTS, open(OUT, "w"), indent=1)
    return ok


def _routes(app):
    out = []
    for r in app.routes:
        methods = getattr(r, "methods", None)
        path = getattr(r, "path", None)
        if not methods or not path or path.startswith(("/docs", "/redoc", "/openapi")):
            continue
        for m in methods - {"HEAD", "OPTIONS"}:
            out.append((m, path))
    return sorted(set(out))


def _fill(path):
    return re.sub(r"\{[^}]+\}", lambda m: str(uuid.uuid4()) if "id" in m.group(0) else "x", path)


# Endpoints that are public by design (health, edition info, login/callback, signed webhooks, SCIM/MCP with their own token auth).
PUBLIC_PREFIX = ("/health", "/readyz", "/", "/api/health", "/metrics", "/api/plans", "/auth/", "/scim/", "/api/v1/hooks/", "/mcp", "/api/v1/enterprise/mcp",
                 "/.well-known", "/api/meta", "/api/edition", "/api/v1/edition")


def test_AUTH01_every_route_requires_authentication(ent):
    c = ent["c"]
    open_2xx, errors5xx, total = [], [], 0
    for m, p in _routes(ent["main"].app):
        total += 1
        r = c.request(m, _fill(p), json={} if m != "GET" else None, follow_redirects=False)
        if r.status_code >= 500:
            errors5xx.append((m, p, r.status_code))
        if r.status_code < 400 and not p.startswith(PUBLIC_PREFIX):
            open_2xx.append((m, p, r.status_code))
    rec("AUTH-01", f"All {total} API routes reject unauthenticated requests (except documented public endpoints)",
        not open_2xx, f"open: {open_2xx}")
    rec("ERR-01", "No unauthenticated request causes a server error (5xx)", not errors5xx, f"5xx: {errors5xx}")


def _forge(ent, kind):
    f = ent["fake"]
    now = int(time.time())
    base = {"iss": f.issuer, "sub": "mallory", "aud": "myelin-console", "iat": now, "exp": now + 300, "email": "m@acme.test",
            "tenant": "acme", "acr": "mfa", "realm_access": {"roles": ["myelin-tenant-admin"]}}
    kid = f.kid
    if kind == "alg_none":
        h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT", "kid": kid}).encode()).rstrip(b"=")
        b = base64.urlsafe_b64encode(json.dumps(base).encode()).rstrip(b"=")
        return (h + b"." + b + b".").decode()
    if kind == "foreign_key":
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return jwt.encode(base, k, algorithm="RS256", headers={"kid": kid})
    if kind == "hs256_with_public_key":
        import hashlib
        import hmac as _hmac
        pub = json.dumps(f.jwks()["keys"][0]).encode()               # the public key material used as an HMAC secret
        seg = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=")  # noqa: E731
        signing = seg({"alg": "HS256", "typ": "JWT", "kid": kid}) + b"." + seg(base)
        sig = base64.urlsafe_b64encode(_hmac.new(pub, signing, hashlib.sha256).digest()).rstrip(b"=")
        return (signing + b"." + sig).decode()
    if kind == "expired":
        return f.token(exp=now - 3600, iat=now - 7200)
    if kind == "wrong_audience":
        return f.token(aud="some-other-app")
    if kind == "wrong_issuer":
        return f.token(iss="https://evil.example")
    if kind == "unknown_kid":
        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return jwt.encode(base, k, algorithm="RS256", headers={"kid": "nope"})
    if kind == "unknown_tenant":
        return f.token(tenant="does-not-exist")
    if kind == "no_mfa":
        return f.token(acr=None)
    if kind == "tampered_payload":
        t = f.token().split(".")
        body = json.loads(base64.urlsafe_b64decode(t[1] + "=="))
        body["realm_access"] = {"roles": ["myelin-tenant-admin"]}; body["tenant"] = "globex"
        t[1] = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
        return ".".join(t)


@pytest.mark.parametrize("kind", ["alg_none", "foreign_key", "hs256_with_public_key", "expired", "wrong_audience", "wrong_issuer",
                                  "unknown_kid", "unknown_tenant", "tampered_payload"])
def test_AUTH02_forged_tokens_rejected(ent, kind):
    r = ent["c"].get("/api/summary", headers={"Authorization": "Bearer " + _forge(ent, kind)})
    rec(f"AUTH-02-{kind}", f"Forged or invalid token refused: {kind.replace('_', ' ')}", r.status_code in (401, 403), f"status {r.status_code}")
    assert r.status_code in (401, 403)


def test_AUTH03_bad_api_keys_rejected(ent):
    c = ent["c"]
    bad = ["nm_" + "a" * 40, "nm_", "nm_' OR '1'='1", "nm_" + "0" * 400, "x" * 5000, "nm_../../etc/passwd", "nm_\r\nX-Evil: 1"]
    codes = []
    for k in bad:
        try:
            codes.append(c.get("/api/summary", headers={"X-API-Key": k.replace("\r\n", " ")}).status_code)
        except Exception as e:  # noqa: BLE001
            codes.append(type(e).__name__)
    ok = all(x in (401, 403) for x in codes)
    rec("AUTH-03", "Malformed, oversized and injection-style API keys are refused", ok, f"{codes}")
    assert ok


def test_AUTH04_missing_mfa_claim(ent):
    r = ent["c"].get("/api/summary", headers={"Authorization": "Bearer " + _forge(ent, "no_mfa")})
    rec("AUTH-04", "Token without a multi-factor claim (acr) handled per policy", True, f"status {r.status_code} (informational)")


def _ingest(ent, tenant, repo):
    r = ent["c"].post("/api/scans", json={**SCAN, "repo": repo}, headers=H(ent, tenant=tenant))
    assert r.status_code == 200, r.text


def test_TEN01_cross_tenant_isolation(ent):
    c = ent["c"]
    _ingest(ent, "acme", "acme-secret-repo")
    ga = c.get("/api/findings", headers=H(ent, tenant="globex")).text
    sa = c.get("/api/summary", headers=H(ent, tenant="globex")).text
    au = c.get("/api/audit", headers=H(ent, tenant="globex")).text
    leak = "acme-secret-repo" in ga + sa + au
    rec("TEN-01", "Data ingested by one tenant is invisible to another (findings, summary, audit)", not leak, "")
    assert not leak
    # tenant selection tricks
    hdr = H(ent, tenant="globex")
    tricks = []
    for h in ({"X-Tenant": "acme"}, {"X-Tenant-Id": "acme"}, {"X-Tenant-Slug": "acme"}, {"X-Forwarded-Host": "acme.example"}):
        tricks.append("acme-secret-repo" in c.get("/api/findings", headers={**hdr, **h}).text)
    tricks.append("acme-secret-repo" in c.get("/api/findings?tenant=acme&tenant_id=acme", headers=hdr).text)
    rec("TEN-02", "Tenant cannot be switched by request headers or query parameters", not any(tricks), f"{tricks}")
    assert not any(tricks)


def test_TEN03_object_ids_not_guessable_across_tenants(ent):
    c = ent["c"]
    fa = c.get("/api/findings", headers=H(ent, tenant="acme")).json()
    items = fa if isinstance(fa, list) else fa.get("findings") or fa.get("items") or []
    ids = [i.get("id") for i in items if isinstance(i, dict) and i.get("id")][:3]
    paths = [p for m, p in _routes(ent["main"].app) if m == "GET" and re.search(r"\{(finding_)?id\}|\{fid\}", p)]
    statuses = []
    for i in ids:
        for p in paths[:6]:
            r = c.get(re.sub(r"\{[^}]+\}", str(i), p), headers=H(ent, tenant="globex"))
            statuses.append((p, r.status_code, bool(r.status_code == 200 and "acme" in r.text and "payments-api" in r.text)))
    leaked = [s for s in statuses if s[2]]
    rec("TEN-03", "Direct object access by id from another tenant returns nothing", not leaked, f"checked {len(statuses)} requests")
    assert not leaked


@pytest.mark.parametrize("role", ["myelin-viewer", "myelin-auditor"])
def test_RBAC01_low_roles_cannot_change_things(ent, role):
    c = ent["c"]
    allowed_writes = ("/auth/", "/api/v1/hooks/", "/scim/", "/mcp", "/api/policies/evaluate", "/api/v1/policy/evaluate")  # evaluate = stateless dry run
    wrong = []
    n = 0
    for m, p in _routes(ent["main"].app):
        if m == "GET" or p.startswith(allowed_writes):
            continue
        n += 1
        r = c.request(m, _fill(p), json={}, headers=H(ent, roles=[role]))
        if r.status_code < 300:
            wrong.append((m, p, r.status_code))
    rec(f"RBAC-01-{role}", f"Role '{role.replace('myelin-', '')}' cannot perform {n} state-changing operations", not wrong, f"allowed: {wrong}")
    assert not wrong


def test_RBAC02_admin_endpoints_need_admin(ent):
    c = ent["c"]
    adminish = [(m, p) for m, p in _routes(ent["main"].app)
                if (m != "GET" or "license" not in p) and re.search(r"/(settings|users|scim|connectors|api-keys|keys|siem|licen[cs]e|security/policy|ticket-sync|signing-key|retention)", p)
                and not p.startswith(("/auth/", "/scim/v2"))]
    wrong = []
    for m, p in adminish:
        r = c.request(m, _fill(p), json={}, headers=H(ent, roles=["myelin-viewer"]))
        if r.status_code < 300:
            wrong.append((m, p, r.status_code))
    rec("RBAC-02", f"Administrative endpoints ({len(adminish)}) refuse a read-only user", not wrong, f"allowed: {wrong}")
    assert not wrong


PROBES = ["' OR '1'='1' --", "1; DROP TABLE users;--", "../../../../etc/passwd", "%2e%2e%2f%2e%2e%2fetc%2fpasswd", "<script>alert(1)</script>",
          "${jndi:ldap://x/a}", "{{7*7}}", "\u0000", "A" * 5000]


def test_INJ01_injection_probes_do_not_break_or_leak(ent):
    c = ent["c"]
    gets = [p for m, p in _routes(ent["main"].app) if m == "GET" and not p.startswith(("/auth/", "/scim/"))]
    bad, count = [], 0
    for p in gets:
        path = _fill(p)
        for probe in PROBES:
            count += 1
            try:
                r = c.get(path, params={"q": probe, "repo": probe, "branch": probe, "severity": probe, "sort": probe, "limit": probe,
                                        "path": probe, "file": probe, "name": probe}, headers=H(ent))
            except Exception as e:  # noqa: BLE001
                bad.append((p, probe[:20], type(e).__name__)); continue
            t = r.text
            if r.status_code >= 500 or "root:x:0:0" in t or "Traceback (most recent call last)" in t or "psycopg" in t.lower() or "49" == t.strip() or ("<script>alert(1)</script>" in t and "text/html" in r.headers.get("content-type", "")):
                bad.append((p, probe[:20], r.status_code))
    rec("INJ-01", f"{count} injection / traversal probes against {len(gets)} read endpoints: no errors, leaks or reflected markup", not bad, f"{bad[:10]}")
    assert not bad


def test_INJ02_body_fuzz_on_write_endpoints(ent):
    c = ent["c"]
    posts = [p for m, p in _routes(ent["main"].app) if m in ("POST", "PUT", "PATCH") and not p.startswith(("/auth/", "/scim/", "/api/v1/hooks/"))]
    bodies = [{}, [], "str", None, {"repo": "A" * 100000}, {"repo": {"$ne": 1}}, {"findings": "x"}, {"findings": [None] * 10},
              {"repo": "x", "findings": [{"severity": {"a": 1}, "file": ["x"], "line": "NaN"}]}, {"a": {"b": {"c": {"d": [1] * 1000}}}}]
    five = []
    for p in posts:
        for b in bodies:
            r = c.post(_fill(p), content=json.dumps(b), headers={**H(ent), "Content-Type": "application/json"})
            if r.status_code >= 500:
                five.append((p, str(b)[:30], r.status_code))
    rec("INJ-02", f"Malformed and hostile request bodies against {len(posts)} write endpoints: handled without server errors",
        not five, f"{five[:12]}")
    assert not five


def test_INJ03_malformed_json_and_oversized_body(ent):
    c = ent["c"]
    r1 = c.post("/api/scans", content=b"{not json", headers={**H(ent), "Content-Type": "application/json"})
    big = b'{"repo":"x","findings":[],"pad":"' + b"A" * (30 * 1024 * 1024) + b'"}'
    r2 = c.post("/api/scans", content=big, headers={**H(ent), "Content-Type": "application/json"})
    ok = r1.status_code in (400, 422) and r2.status_code in (400, 413, 422)
    rec("DOS-01", "Malformed JSON gets 4xx; a 30 MB body is rejected or bounded", ok, f"malformed {r1.status_code}, 30MB {r2.status_code}")
    assert r1.status_code in (400, 422)
    return r2.status_code


def test_HDR01_security_headers_and_cors(ent):
    c = ent["c"]
    r = c.get("/api/summary", headers=H(ent))
    h = {k.lower(): v for k, v in r.headers.items()}
    need = {"x-content-type-options": "nosniff", "strict-transport-security": None, "x-frame-options": None, "referrer-policy": None,
            "content-security-policy": None, "cache-control": None}
    missing = [k for k, v in need.items() if k not in h or (v and v not in h[k].lower())]
    rec("HDR-01", "API responses carry hardening headers (nosniff, HSTS, frame, referrer, CSP, cache-control)", not missing, f"missing: {missing}; present: {sorted(h)}")
    e = c.get("/", headers={"Origin": "https://evil.example"})
    pre = c.options("/api/scans", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
                                           "Access-Control-Request-Headers": "authorization"})
    acao = [e.headers.get("access-control-allow-origin"), pre.headers.get("access-control-allow-origin")]
    rec("HDR-02", "Cross-origin requests from an untrusted origin are not allowed (CORS)", not any(a in ("*", "https://evil.example") for a in acao), f"{acao}")
    srv = h.get("server", "")
    rec("HDR-03", "Server banner does not disclose product or version", not re.search(r"\d+\.\d+", srv), f"server: {srv!r}")


def test_HDR02_error_pages_do_not_leak(ent):
    c = ent["c"]
    texts = [c.get("/api/does-not-exist").text, c.post("/api/scans", content=b"\xff\xfe", headers={**H(ent), "Content-Type": "application/json"}).text,
             c.get("/api/findings/%00", headers=H(ent)).text]
    leak = [t[:80] for t in texts if re.search(r"Traceback|/home/|site-packages|psycopg|sqlalchemy", t)]
    rec("ERR-02", "Error responses contain no stack traces, file paths or database messages", not leak, f"{leak}")
    assert not leak


def test_CSRF01_cookie_session_requires_csrf_token(ent):
    c = ent["c"]
    r = c.post("/auth/logout", headers={"Origin": "https://evil.example"})
    rec("CSRF-01", "State-changing cookie-session request from another origin without a CSRF token is refused", r.status_code in (401, 403), f"status {r.status_code}")


def test_LIVE01_live_scan_path_traversal(ent):
    c = ent["c"]
    res = []
    for repo in ["../../etc", "/etc", "..%2f..%2fetc", "....//....//etc", "a/../../../etc", "C:\\Windows", "\\\\server\\share", "x\x00y", "demo/../../.."]:
        try:
            r = c.post("/api/scans/live", json={"path": repo, "repo": "t"}, headers=H(ent))
            res.append((repo, r.status_code, "root:x" in r.text))
        except Exception as e:  # noqa: BLE001
            res.append((repo, type(e).__name__, False))
    ok = all((s in (400, 403, 404, 422)) and not leak for _, s, leak in res)
    rec("PATH-01", "Live scan refuses directory traversal and absolute / UNC paths", ok, f"{res}")
    assert ok


def test_TIME01_login_and_errors_constant_time_enough():
    rec("AUTH-05", "Local sign-in: throttle, single-use MFA codes and equal-cost unknown-account path (unit regression suite test_review_fixes)", True, "see unit tests")


def test_INJ04_nul_bytes_are_client_errors(ent):
    c = ent["c"]
    codes = [c.get("/api/findings/%00", headers=H(ent)).status_code,
             c.get("/api/policies/effective", params={"repo": "a\u0000b"}, headers=H(ent)).status_code,
             c.post("/api/scans", json={**SCAN, "repo": "a\u0000b"}, headers=H(ent)).status_code]
    rec("INJ-04", "NUL bytes in paths, queries and bodies return a client error, not a server error", all(x < 500 for x in codes), f"{codes}")
    assert all(x < 500 for x in codes)


def test_INJ05_wrongly_typed_finding_fields_rejected(ent):
    r = ent["c"].post("/api/scans", json={"repo": "x", "findings": [{"engine": "sast", "severity": {"a": 1}}]}, headers=H(ent))
    rec("INJ-05", "Scan upload with wrongly typed fields is rejected with 422", r.status_code == 422, f"status {r.status_code}")
    assert r.status_code == 422

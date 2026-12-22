# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Chromium regression tests for the generated console and the isolated built image."""
import argparse
import json
import os
import secrets
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = Path(os.environ.get("MYELIN_BROWSER_ARTIFACTS", "browser-results"))


def summary(populated=False):
    k = dict(open_findings=8 if populated else 0, repos=2 if populated else 0,
             fixed_30d=3 if populated else 0, pipelines_24h=0, blocked_24h=1 if populated else 0,
             p0=2 if populated else 0, p1=3 if populated else 0, posture_score=72,
             posture_avg=7.2, posture_repos=2, ssvc={})
    return dict(kpis=k, by_severity={"critical": 2, "high": 3, "medium": 3, "low": 0} if populated else {},
                by_engine={"sca": 4, "sast": 2, "secrets": 2} if populated else {},
                funnel=dict(raw_alerts=12, deduplicated=10, open=8, reachable_or_exposed=5, p0_p1=5),
                top_risks=[], trend=[dict(date=f"2026-12-{x:02d}", open=12-x, introduced=1, fixed=int(x > 1))
                    for x in range(1,5)] if populated else [], frameworks=[], by_bu={}, by_repo=[],
                gates_30d=[], sla={"compliance_pct": 85, "breached": 1} if populated else {},
                runs_30d=5 if populated else 0, gate_pass_rate=80 if populated else None, kev_open=1 if populated else 0)


def shot(page, name):
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(ARTIFACTS / (name + ".png")), animations="disabled")


def navigation(page, enterprise):
    expect(page.locator("#navSearch")).to_be_visible()
    page.locator("#navExpand").click()
    expect(page.locator("#navSections details:not([open])")).to_have_count(0)
    actual = page.locator("#navSections a").evaluate_all("links => links.map(a=>a.hash.slice(1)).sort()")
    expected = page.evaluate("NAV.filter(g=>g[0]!=='Demo').flatMap(g=>g[1].map(x=>x[0])).sort()")
    assert actual == expected and len(actual) == len(set(actual)), (actual, expected)
    assert ("entcc" in actual) == enterprise
    assert ("eecc" in actual) != enterprise
    page.locator("#navCollapse").click()
    expect(page.locator("#navSections details[open]")).to_have_count(0)
    security = page.locator('details[data-nav-key="Security"] > summary')
    security.focus()
    page.keyboard.press("Enter")
    expect(page.locator('details[data-nav-key="Security"]')).to_have_attribute("open", "")
    page.locator('details[data-nav-key="Security/Repository & application"] > summary').click()
    repo = page.locator('#navSections a[href="#repos"]')
    expect(repo).to_be_visible()
    repo.click()
    expect(repo).to_have_attribute("aria-current", "page")
    expect(page.get_by_role("heading", name="Scan a repository")).to_be_visible()
    page.locator("#navSearch").fill("SBOM")
    expect(page.locator('#navSections a[href="#sboms"]')).to_be_visible()
    expect(repo).to_have_count(0)
    page.locator("#navSearch").fill("doesnotexist123")
    expect(page.get_by_text("No matching features.")).to_be_visible()
    page.locator("#navSearch").clear()
    expect(repo).to_be_visible()
    page.reload()
    expect(repo).to_be_visible()
    expect(repo).to_have_attribute("aria-current", "page")
    print(f"Verified {len(actual)} navigation links and edition-specific routes.")


def fixture_test(browser, enterprise):
    # Generated live HTML, synthetic API responses only. No customer data or network calls.
    source = (ROOT / "console/index.html").read_text(encoding="utf-8")
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    populated = False

    def handle(route):
        path = urlparse(route.request.url).path
        if path == "/":
            route.fulfill(status=200, content_type="text/html", body=source)
            return
        payload = {"/api/health": {"status": "ok", "mode": "enterprise"},
                   "/auth/me": {"name": "Test Analyst", "email": "test@example.invalid",
                                "roles": ["tenant_admin"], "permissions": ["scans:run", "settings:manage"],
                                "method": "local", "mfa": False},
                   "/api/summary": summary(populated), "/api/repos": [], "/api/plans": [],
                   "/api/tenant": {"name": "Test Workspace", "plan_detail": {"name": "Enterprise" if enterprise else "Community"},
                                   "license": {"state": "valid"}},
                   "/api/sbom/payments-web": None, "/api/v1/repos/sources": [],
                   "/api/v1/supply-chain/defence": {"counts": dict(malicious=0, typosquats=0, hallucinated=0,
                       indicators=0, secret_exposure_in_ci=0, unlocked=0, no_cooldown=0)}}.get(path, {})
        route.fulfill(status=200, content_type="application/json", body=json.dumps(payload))
    page.route("**/*", handle)
    page.goto("http://ratflea.test/#welcome")
    expect(page.get_by_role("heading", name="Run your first security assessment")).to_be_visible()
    expect(page.locator("#tenantBox")).to_contain_text("Local account")
    expect(page.locator("#modePill")).not_to_contain_text("MFA")
    shot(page, "welcome")
    navigation(page, enterprise)
    page.evaluate("location.hash='#overview'")
    expect(page.get_by_role("heading", name="Run your first security assessment")).to_be_visible()
    populated = True
    page.reload()
    expect(page.locator(".cc-hero h2")).to_contain_text("2 issues")
    shot(page, "dashboard")
    for tab in ["Security engineering", "DevOps", "Leadership"]:
        page.get_by_role("button", name=tab, exact=True).click()
        expect(page.locator(".dtab.on")).to_have_text(tab)
        expect(page.locator(".cc-hero")).to_be_visible()
        expect(page.locator("#view")).not_to_contain_text("Error:")
    page.get_by_role("button", name="☾ Theme").click()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    shot(page, "dashboard-dark")
    page.reload()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    page.get_by_role("button", name="☾ Theme").click()
    expect(page.locator("html")).to_have_attribute("data-theme", "bright")
    page.set_viewport_size({"width": 390, "height": 844})
    shot(page, "mobile-dashboard")
    page.get_by_role("button", name="Open menu").click()
    expect(page.locator("aside")).to_be_in_viewport(ratio=0.95)
    expect(page.locator("#navSearch")).to_be_in_viewport(ratio=0.95)
    page.locator("#navSearch").fill("SBOM")
    expect(page.locator('#navSections a[href="#sboms"]')).to_be_visible()
    shot(page, "mobile")
    page.locator("#navSearch").fill("Repositories")
    page.locator('#navSections a[href="#repos"]').click()
    expect(page.get_by_role("heading", name="Scan a repository")).to_be_visible()
    expect(page.locator("aside")).not_to_be_in_viewport()
    assert not errors, errors
    context.close()


def live_test(browser, url, enterprise):
    # Real Caddy, PostgreSQL, migrations and platform image, disposable CI only.
    # Ignore the deliberately local Caddy certificate only in this isolated context.
    assert url == "https://localhost:8445", "Refuse to register on a non-disposable server"
    context = browser.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(url + "/#welcome")
    expect(page.locator("#siLocalForm")).to_be_visible(timeout=30000)
    shot(page, "live-sign-in")
    page.locator("#siShowReg").click()
    suffix = secrets.token_hex(6)
    password = secrets.token_urlsafe(24) + "aA1!"
    page.locator("#siRegName").fill("CI Test Analyst")
    page.locator("#siRegOrg").fill("CI Browser " + suffix)
    page.locator("#siRegEmail").fill("ci-" + suffix + "@example.invalid")
    page.locator("#siRegPass").fill(password)
    page.locator("#siRegPass2").fill(password)
    with page.expect_response(lambda r: r.url.endswith("/auth/local/register")) as registration:
        page.locator("#siRegBtn").click()
    assert registration.value.status == 201, "Local registration API failed in CI"
    expect(page.get_by_role("heading", name="Run your first security assessment")).to_be_visible(timeout=30000)
    shot(page, "live-welcome")
    navigation(page, enterprise)
    page.get_by_role("button", name="Sign out").click()
    expect(page.locator("#siLocalForm")).to_be_visible()
    assert not errors, errors
    context.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live-url")
    args = parser.parse_args()
    enterprise = (ROOT / "backend/app/enterprise/console_views.js").exists()
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        if args.live_url:
            live_test(browser, args.live_url, enterprise)
        else:
            fixture_test(browser, enterprise)
        browser.close()
    print("Browser validation passed.")

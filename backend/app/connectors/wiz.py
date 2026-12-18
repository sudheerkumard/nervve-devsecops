# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Wiz connector (Wiz GraphQL API, read-only).

Least privilege: a Wiz service account with read access to issues and vulnerability findings. The connector
mints a short-lived OAuth token with the service account's client ID and secret, then sends read-only
GraphQL queries. It never changes an issue, status or note in Wiz.

Secret (JSON): {"client_id": "...", "client_secret": "..."}
Config: api_url (tenant GraphQL endpoint, e.g. https://api.us1.app.wiz.io/graphql), optional token_url,
audience, page_size and max_pages.
"""
from .base import Connector, ConnectorError, SyncResult, register

DEFAULT_TOKEN_URL = "https://auth.app.wiz.io/oauth/token"
DEFAULT_AUDIENCE = "wiz-api"
SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFORMATIONAL": "info"}

ISSUES_QUERY = """
query RatFleaIssues($first: Int!, $after: String) {
  issuesV2(first: $first, after: $after, filterBy: {status: [OPEN]}) {
    nodes {
      id
      type
      severity
      status
      title
      description
      createdAt
      entitySnapshot { id name type cloudPlatform region subscriptionExternalId }
      sourceRule { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

VULN_QUERY = """
query RatFleaVulnerabilities($first: Int!, $after: String) {
  vulnerabilityFindings(first: $first, after: $after, filterBy: {status: [OPEN]}) {
    nodes {
      id
      name
      CVEDescription
      CVSSSeverity
      score
      severity
      status
      hasCisaKevExploit
      hasExploit
      portalUrl
      firstDetectedAt
      lastDetectedAt
      remediation
      detailedName
      version
      fixedVersion
      vulnerableAsset {
        ... on VulnerableAssetBase { id name type region }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""


@register
class WizConnector(Connector):
    kind = "wiz"
    title = "Wiz (GraphQL, read-only)"
    config_fields = {"api_url": "Wiz GraphQL endpoint, e.g. https://api.us1.app.wiz.io/graphql",
                     "?token_url": "OAuth token endpoint (default https://auth.app.wiz.io/oauth/token)",
                     "?audience": "OAuth audience (default wiz-api)",
                     "?page_size": "Items per page (default 100, maximum 500)",
                     "?max_pages": "Maximum pages per resource per sync (default 10)"}
    least_privilege = {"summary": "Wiz service account with read access to issues and vulnerability findings; read-only GraphQL queries",
                       "policy_file": ""}

    def _url(self, field, default=""):
        url = (self.config.get(field) or default).rstrip("/")
        if not url.startswith("https://"):
            raise ConnectorError(f"{field} must use HTTPS")
        return url

    @property
    def api(self):
        return self._url("api_url")

    def _token(self) -> str:
        c = self.secret_json()
        if not c.get("client_id") or not c.get("client_secret"):
            raise ConnectorError("Wiz credential needs client_id and client_secret")
        r = self.http.post(self._url("token_url", DEFAULT_TOKEN_URL),
                           data={"grant_type": "client_credentials", "audience": self.config.get("audience") or DEFAULT_AUDIENCE,
                                 "client_id": c["client_id"], "client_secret": c["client_secret"]},
                           headers={"Accept": "application/json"})
        if r.status_code != 200:
            raise ConnectorError(f"Wiz token request failed ({r.status_code})")
        try:
            return r.json()["access_token"]
        except (KeyError, ValueError):
            raise ConnectorError("Wiz token response has no access_token") from None

    def _graphql(self, tok, query, variables):
        r = self.http.post(self.api, json={"query": query, "variables": variables},
                           headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"})
        if r.status_code in (401, 403):
            raise ConnectorError(f"Wiz refused the credential ({r.status_code})")
        if r.status_code != 200:
            raise ConnectorError(f"Wiz GraphQL request failed ({r.status_code})")
        try:
            body = r.json()
        except ValueError:
            raise ConnectorError("Wiz GraphQL response is not JSON") from None
        if body.get("errors"):
            msg = body["errors"][0].get("message") if isinstance(body["errors"][0], dict) else str(body["errors"][0])
            raise ConnectorError(f"Wiz GraphQL error: {msg}")
        return body.get("data") or {}

    def _pages(self, tok, query, key):
        size = max(1, min(int(self.config.get("page_size") or 100), 500))
        max_pages = max(1, min(int(self.config.get("max_pages") or 10), 100))
        after, out = None, []
        for _ in range(max_pages):
            data = self._graphql(tok, query, {"first": size, "after": after})
            block = data.get(key) or {}
            out += block.get("nodes") or []
            info = block.get("pageInfo") or {}
            if not info.get("hasNextPage") or not info.get("endCursor"):
                break
            after = info["endCursor"]
        return out

    def test(self) -> dict:
        self.api
        tok = self._token()
        self._graphql(tok, "query { __typename }", {})
        return {"ok": True}

    def sync(self) -> SyncResult:
        self.api
        tok, out = self._token(), SyncResult()
        for issue in self._pages(tok, ISSUES_QUERY, "issuesV2"):
            ent = issue.get("entitySnapshot") or {}
            rule = issue.get("sourceRule") or {}
            sev = SEVERITY.get(str(issue.get("severity") or "").upper(), "medium")
            kind = str(issue.get("type") or "").upper()
            engine = "runtime" if "THREAT" in kind or "DETECTION" in kind else "cloud"
            repo = f"wiz:{ent.get('subscriptionExternalId') or ent.get('id') or 'account'}"
            out.findings.append({
                "engine": engine, "rule_id": "WIZ-" + str(rule.get("id") or issue.get("id") or "issue")[:64],
                "title": issue.get("title") or rule.get("name") or "Wiz issue", "severity": sev,
                "repo": repo, "file": ent.get("name") or ent.get("id") or "", "exposure": "internal",
                "remediation": issue.get("description") or "", "source": "wiz",
                "wiz_id": issue.get("id"), "wiz_status": issue.get("status"), "wiz_type": issue.get("type"),
                "cloud_platform": ent.get("cloudPlatform"), "region": ent.get("region"),
            })
            out.assets.append({"type": ent.get("type") or "cloud-resource", "id": ent.get("id") or issue.get("id"),
                               "name": ent.get("name"), "platform": ent.get("cloudPlatform"), "region": ent.get("region")})
        for v in self._pages(tok, VULN_QUERY, "vulnerabilityFindings"):
            asset = v.get("vulnerableAsset") or {}
            sev = SEVERITY.get(str(v.get("severity") or v.get("CVSSSeverity") or "").upper(), "medium")
            cve = v.get("name") or ""
            repo = f"wiz:{asset.get('id') or 'asset'}"
            out.findings.append({
                "engine": "sca", "rule_id": cve if cve.startswith("CVE-") else "WIZ-" + str(v.get("id") or "vuln")[:64],
                "cve": cve if cve.startswith("CVE-") else None, "title": v.get("CVEDescription") or v.get("name") or "Wiz vulnerability",
                "severity": sev, "cvss": v.get("score"), "kev": bool(v.get("hasCisaKevExploit")),
                "package": v.get("detailedName") or v.get("name"), "version": v.get("version"),
                "fixed_version": v.get("fixedVersion"), "repo": repo, "file": asset.get("name") or asset.get("id") or "",
                "exposure": "internal", "remediation": v.get("remediation") or "", "source": "wiz",
                "wiz_id": v.get("id"), "wiz_status": v.get("status"), "wiz_url": v.get("portalUrl"),
            })
            out.assets.append({"type": asset.get("type") or "cloud-resource", "id": asset.get("id") or v.get("id"),
                               "name": asset.get("name"), "region": asset.get("region")})
        return out

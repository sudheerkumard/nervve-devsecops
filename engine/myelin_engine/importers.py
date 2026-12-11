# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Bring-your-own-scanner import.

Results from other tools are converted to RAT Flea DevSec findings, then go through the same de-duplication, risk scoring,
policy gate, ticketing, reporting and VEX as RAT Flea DevSec's own engines. Supported, detected automatically:

  SARIF 2.1.0 (any SARIF producer, e.g. CodeQL or Semgrep)
  CycloneDX 1.4+ JSON (vulnerabilities section; a plain SBOM is matched against RAT Flea DevSec's vulnerability intelligence)
  Trivy JSON · Grype JSON · Semgrep JSON · Gitleaks JSON · Checkov JSON · Bandit JSON · OWASP ZAP JSON
  Sonar (server or cloud) issues and security hotspots JSON (security issues only: vulnerabilities and hotspots)
  Burp Suite issues XML export (Burp Suite Professional / DAST "Report selected issues" → XML)
"""
import json
import re

from . import normalize

SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
CWE_RX = re.compile(r"CWE[-_ ]?(\d+)", re.I)


class ImportError_(ValueError):
    pass


DEFENDER_SEV = {"high": "high", "medium": "medium", "low": "low", "informational": "info", "critical": "critical"}


def _defender_items(doc) -> list[dict]:
    """Alerts or assessments from `az security alert|assessment list`, the REST list (value[]) or Resource Graph (data[])."""
    items = doc if isinstance(doc, list) else (doc.get("value") or doc.get("data") or doc.get("items") or []) if isinstance(doc, dict) else []
    return [i for i in items if isinstance(i, dict)]


def _defender_kind(doc) -> str:
    for i in _defender_items(doc)[:5]:
        pr = i.get("properties") if isinstance(i.get("properties"), dict) else i
        if "alertDisplayName" in pr or ("alertType" in pr and "severity" in pr):
            return "alerts"
        st = pr.get("status")
        if ("displayName" in pr and isinstance(st, dict) and "code" in st and ("resourceDetails" in pr or "metadata" in pr)) or \
                ("resourceDetails" in pr and "metadata" in pr):
            return "assessments"
    return ""


def detect(doc, filename: str = "") -> str:
    name = filename.lower()
    if _defender_kind(doc):
        return "defender"
    if _wiz_kind(doc):
        return "wiz"
    if isinstance(doc, list):
        if doc and isinstance(doc[0], dict) and "RuleID" in doc[0]:
            return "gitleaks"
        if doc and isinstance(doc[0], dict) and "check_type" in doc[0]:
            return "checkov"
        if not doc and "gitleaks" in name:
            return "gitleaks"
        raise ImportError_("unrecognised JSON list")
    if not isinstance(doc, dict):
        raise ImportError_("not a JSON object")
    if str(doc.get("version", "")).startswith("2.1") and "runs" in doc:
        return "sarif"
    if doc.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if "Results" in doc and ("ArtifactName" in doc or "SchemaVersion" in doc):
        return "trivy"
    if "matches" in doc and ("descriptor" in doc or "source" in doc):
        return "grype"
    if "results" in doc and "errors" in doc and ("paths" in doc or "version" in doc) and \
            all("check_id" in r for r in (doc.get("results") or [])[:5]):
        return "semgrep"
    if "results" in doc and isinstance(doc.get("results"), dict) and "failed_checks" in doc["results"]:
        return "checkov"
    if "results" in doc and "metrics" in doc and "generated_at" in doc:
        return "bandit"
    if "site" in doc and ("@version" in doc or "@programName" in doc or "@generated" in doc):
        return "zap"
    if ("issues" in doc or "hotspots" in doc) and ("paging" in doc or "total" in doc) and \
            all(isinstance(i, dict) and ("rule" in i or "ruleKey" in i or "securityCategory" in i)
                for i in (doc.get("issues") or doc.get("hotspots") or [])[:5]):
        return "sonar"
    raise ImportError_("unrecognised format: supported are SARIF, CycloneDX, Trivy, Grype, Semgrep, Gitleaks, Checkov, Bandit, "
                       "ZAP, Sonar, Burp Suite XML, Microsoft Defender for Cloud and Wiz")


def sarif(doc: dict, repo: str) -> list[dict]:
    out = []
    for run in doc.get("runs") or []:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = driver.get("name") or "sarif"
        rules = {r.get("id"): r for r in driver.get("rules") or []}
        for res in run.get("results") or []:
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or "sarif"
            rule = rules.get(rid) or {}
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            sev = SARIF_LEVEL.get(level, "medium")
            sec = props.get("security-severity")             # GitHub convention, CVSS-like 0-10
            try:
                s = float(sec)
                sev = "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
            except (TypeError, ValueError):
                pass
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            msg = (res.get("message") or {}).get("text") or (rule.get("shortDescription") or {}).get("text") or rid
            text = " ".join(map(str, [rid, msg, props.get("tags", ""), rule.get("name", "")]))
            cve = (CVE_RX.search(text) or [None])[0]
            cwe = CWE_RX.search(text)
            tags = " ".join(map(str, props.get("tags") or [])).lower()
            eng = "secrets" if "secret" in tags or "secret" in tool.lower() else "sca" if cve and "dependenc" in text.lower() else \
                "iac" if any(k in tags for k in ("iac", "terraform", "kubernetes", "docker")) else "sast"
            out.append({"engine": eng, "rule_id": str(rid)[:120], "title": str(msg)[:200], "severity": sev, "cve": cve,
                        "cwe": f"CWE-{int(cwe.group(1))}" if cwe else None,
                        "file": ((loc.get("artifactLocation") or {}).get("uri") or "").replace("file://", ""),
                        "line": (loc.get("region") or {}).get("startLine"), "repo": repo, "source_tool": tool,
                        "remediation": (rule.get("help") or {}).get("text")})
    return out


def _cdx_sev(v):
    for r in v.get("ratings") or []:
        s = str(r.get("severity") or "").lower()
        if s in ("critical", "high", "medium", "low", "info"):
            return s, r.get("score")
    return "medium", None


def cyclonedx(doc: dict, repo: str) -> list[dict]:
    comps = {c.get("bom-ref"): c for c in doc.get("components") or []}
    vulns = doc.get("vulnerabilities") or []
    out = []
    for v in vulns:
        sev, score = _cdx_sev(v)
        vid = v.get("id") or ""
        fixed = None
        for rec in (v.get("recommendation") or "",):
            m = re.search(r"(\d+(?:\.\d+)+)", rec)
            fixed = m.group(1) if m else None
        for a in v.get("affects") or [{"ref": None}]:
            c = comps.get(a.get("ref")) or {}
            out.append({"engine": "sca", "rule_id": vid, "cve": vid if vid.startswith("CVE-") else None, "advisory": vid,
                        "title": f"{c.get('name', '?')}@{c.get('version', '?')}: {(v.get('description') or vid)[:160]}",
                        "severity": sev, "cvss": score, "package": c.get("name"), "version": c.get("version"), "purl": c.get("purl"),
                        "fixed_version": fixed, "cwe": f"CWE-{(v.get('cwes') or [None])[0]}" if v.get("cwes") else None,
                        "repo": repo, "source_tool": "cyclonedx"})
    if not vulns and comps:                       # a plain SBOM: match it against RAT Flea DevSec's vulnerability intelligence
        from . import sbom as _sbom
        inv = []
        for c in comps.values():
            p = c.get("purl") or ""
            m = re.match(r"pkg:([a-z]+)/(.+)@([^?#]+)", p)
            if m:
                eco, name = m.group(1), m.group(2)
                eco = {"pypi": "pypi", "npm": "npm", "maven": "maven", "golang": "go", "nuget": "nuget", "cargo": "cargo",
                       "gem": "rubygems"}.get(eco, eco)
                inv.append({"ecosystem": eco, "name": name.replace("/", ":") if eco == "maven" else name, "version": m.group(3),
                            "file": "sbom", "scope": "required", "purl": p})
        out = _sbom.match_advisories(inv, repo)
        for f in out:
            f["source_tool"] = "cyclonedx-sbom"
    return out


def zap(doc: dict, repo: str) -> list[dict]:
    out = []
    for site in doc.get("site") or []:
        for a in site.get("alerts") or []:
            inst = (a.get("instances") or [{}])[0]
            cwe = a.get("cweid")
            out.append({"engine": "dast", "rule_id": f"ZAP-{a.get('pluginid')}", "title": a.get("name") or a.get("alert"),
                        "severity": ZAP_RISK.get(str(a.get("riskcode")), "medium"),
                        "file": f"{inst.get('method', 'GET')} {inst.get('uri', site.get('@name', ''))}", "url": inst.get("uri"),
                        "cwe": f"CWE-{cwe}" if cwe and str(cwe) not in ("0", "-1") else None,
                        "remediation": re.sub(r"<[^>]+>", "", a.get("solution") or "")[:500], "repo": repo, "source_tool": "zap"})
    return out


SONAR_SEV = {"BLOCKER": "critical", "CRITICAL": "high", "MAJOR": "medium", "MINOR": "low", "INFO": "info",
             "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO_": "info"}
SONAR_HOTSPOT = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def _sonar_file(component: str) -> str:
    return component.split(":", 1)[1] if ":" in (component or "") else (component or "")


def sonar(doc: dict, repo: str) -> list[dict]:
    """Sonar (server or cloud) Web API output: /api/issues/search (only vulnerabilities and issues with a security
    impact; code smells and bugs stay in Sonar) and /api/hotspots/search (security hotspots to review)."""
    out = []
    for i in doc.get("issues") or []:
        sec = [m for m in i.get("impacts") or [] if m.get("softwareQuality") == "SECURITY"]
        if i.get("type") != "VULNERABILITY" and not sec:
            continue
        if str(i.get("status") or "").upper() in ("CLOSED", "RESOLVED") or i.get("resolution"):
            continue
        sev = SONAR_SEV.get(str(sec[0]["severity"]).upper()) if sec else SONAR_SEV.get(str(i.get("severity") or "").upper())
        tags = " ".join(i.get("tags") or [])
        cwe = CWE_RX.search(tags + " " + str(i.get("message") or ""))
        out.append({"engine": "sast", "rule_id": f"SONAR-{i.get('rule')}", "title": i.get("message") or i.get("rule"),
                    "severity": sev or "medium", "file": _sonar_file(i.get("component", "")), "line": i.get("line"),
                    "cwe": f"CWE-{cwe.group(1)}" if cwe else None, "repo": repo, "source_tool": "sonar",
                    "external_id": i.get("key")})
    for h in doc.get("hotspots") or []:
        if str(h.get("status") or "").upper() == "REVIEWED" and str(h.get("resolution") or "").upper() in ("SAFE", "FIXED"):
            continue
        out.append({"engine": "sast", "rule_id": f"SONAR-{h.get('ruleKey') or h.get('securityCategory')}",
                    "title": f"Security hotspot: {h.get('message') or h.get('securityCategory')}",
                    "severity": SONAR_HOTSPOT.get(str(h.get("vulnerabilityProbability") or "").upper(), "medium"),
                    "file": _sonar_file(h.get("component", "")), "line": h.get("line"), "repo": repo,
                    "source_tool": "sonar", "external_id": h.get("key"), "confidence": "low"})
    return out


BURP_SEV = {"high": "high", "medium": "medium", "low": "low", "information": "info", "info": "info"}


def _xml_safe(text: str):
    """Parse an XML export without entity expansion: an internal DTD (Burp writes one) is removed unless it declares
    entities, which are refused."""
    import xml.etree.ElementTree as ET
    if re.search(r"<!ENTITY", text, re.I):
        raise ImportError_("XML with entity declarations is refused")
    text = re.sub(r"<!DOCTYPE[^\[>]*(\[.*?\])?\s*>", "", text, count=1, flags=re.S)
    try:
        return ET.fromstring(text)
    except ET.ParseError as e:
        raise ImportError_(f"not valid XML ({e})") from None


def burp(root, repo: str) -> list[dict]:
    """Burp Suite issues XML: <issues><issue>… name, host, path, severity, confidence, vulnerabilityClassifications."""
    out = []
    for it in root.iter("issue"):
        g = lambda tag: (it.findtext(tag) or "").strip()  # noqa: E731
        if g("confidence").lower() == "false positive":
            continue
        host, path = g("host"), g("path")
        cwe = CWE_RX.search(g("vulnerabilityClassifications"))
        clean = lambda t: re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t)).strip()  # noqa: E731
        out.append({"engine": "dast", "rule_id": f"BURP-{g('type') or g('name')}", "title": g("name"),
                    "severity": BURP_SEV.get(g("severity").lower(), "medium"), "file": f"{host}{path}" or g("location"),
                    "url": f"{host}{path}" or None, "cwe": f"CWE-{cwe.group(1)}" if cwe else None,
                    "confidence": {"certain": "high", "firm": "medium", "tentative": "low"}.get(g("confidence").lower()),
                    "remediation": clean(g("remediationBackground") or g("remediationDetail"))[:500], "repo": repo,
                    "source_tool": "burp", "external_id": g("serialNumber") or None})
    return out


def defender(doc, repo: str) -> list[dict]:
    """Microsoft Defender for Cloud: active security alerts (workload and App Service / VM / SQL threat detections, imported as
    runtime findings) and unhealthy security recommendations (posture, imported as cloud-posture findings)."""
    out = []
    for item in _defender_items(doc):
        pr = item.get("properties") if isinstance(item.get("properties"), dict) else item
        if "alertDisplayName" in pr or ("alertType" in pr and "severity" in pr):
            if str(pr.get("status") or "Active").lower() in ("dismissed", "resolved"):
                continue
            ids = [x for x in (pr.get("resourceIdentifiers") or []) if isinstance(x, dict) and x.get("azureResourceId")]
            rid = (ids[0]["azureResourceId"] if ids else "") or str(pr.get("compromisedEntity") or "")
            steps = pr.get("remediationSteps") or []
            ent = pr.get("entities") or []
            out.append({"engine": "runtime", "rule_id": "DFC-" + str(pr.get("alertType") or item.get("name") or "alert")[:80],
                        "title": str(pr.get("alertDisplayName") or pr.get("alertType") or "Defender for Cloud alert")[:300],
                        "severity": DEFENDER_SEV.get(str(pr.get("severity") or "").lower(), "medium"),
                        "file": rid or "azure", "line": None, "category": "runtime", "provider": "azure", "account": _sub(rid),
                        "resource": {"id": rid, "type": _rtype(rid), "name": rid.rsplit("/", 1)[-1] or str(pr.get("compromisedEntity") or "")},
                        "evidence": str(pr.get("description") or "")[:300],
                        "remediation": " ".join(steps if isinstance(steps, list) else [str(steps)])[:600] or
                        "Investigate the resource in Defender for Cloud and isolate it if the activity is not expected.",
                        "tactics": [t.strip() for t in str(pr.get("intent") or "").split(",") if t.strip()],
                        "first_event": pr.get("startTimeUtc") or pr.get("timeGeneratedUtc"), "last_event": pr.get("endTimeUtc"),
                        "entities": len(ent), "reachable": True, "exposure": "internal", "source_tool": "defender-for-cloud",
                        "external_id": str(item.get("name") or pr.get("systemAlertId") or "") or None, "url": pr.get("alertUri")})
        else:
            st = (pr.get("status") or {}).get("code")
            if str(st or "").lower() != "unhealthy":
                continue
            meta = pr.get("metadata") or {}
            rd = pr.get("resourceDetails") or {}
            rid = str(rd.get("Id") or rd.get("id") or "")
            out.append({"engine": "cspm", "rule_id": "DFC-" + str(item.get("name") or pr.get("displayName") or "assessment")[:80],
                        "title": str(pr.get("displayName") or meta.get("displayName") or "Defender for Cloud recommendation")[:300],
                        "severity": DEFENDER_SEV.get(str(meta.get("severity") or "").lower(), "medium"),
                        "file": rid or "azure", "line": None, "category": "configuration", "provider": "azure", "account": _sub(rid),
                        "resource": {"id": rid, "type": _rtype(rid), "name": rid.rsplit("/", 1)[-1]},
                        "evidence": str(meta.get("description") or pr.get("description") or "")[:300],
                        "remediation": str(meta.get("remediationDescription") or "")[:600] or "Follow the recommendation in Defender for Cloud.",
                        "exposure": "internal", "source_tool": "defender-for-cloud", "external_id": str(item.get("name") or "") or None})
    return out


WIZ_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info", "info": "info"}


def _wiz_nodes(doc) -> list[dict]:
    """Issues or vulnerability findings from the Wiz API (data.issues.nodes, data.vulnerabilityFindings.nodes), a saved report
    ({"issues": [...]}) or a bare list."""
    if isinstance(doc, list):
        items = doc
    elif isinstance(doc, dict):
        d = doc.get("data") if isinstance(doc.get("data"), dict) else doc
        items = []
        for k in ("issues", "vulnerabilityFindings", "findings", "nodes", "results"):
            v = d.get(k)
            if isinstance(v, dict):
                v = v.get("nodes") or v.get("items") or []
            if isinstance(v, list):
                items = v
                break
    else:
        items = []
    return [i for i in items if isinstance(i, dict)]


def _wiz_kind(doc) -> str:
    for i in _wiz_nodes(doc)[:5]:
        if "entitySnapshot" in i or (("sourceRule" in i or "control" in i) and "severity" in i and "status" in i):
            return "issues"
        if "vulnerableAsset" in i or ("detailedName" in i and "fixedVersion" in i) or ("hasCisaKevExploit" in i and "name" in i):
            return "vulnerabilities"
    return ""


def wiz(doc, repo: str) -> list[dict]:
    """Wiz: open issues (posture, toxic combinations, threat detections) and vulnerability findings on cloud workloads,
    imported as cloud-posture and runtime findings so the release gate and the owners' queues see them."""
    out = []
    for i in _wiz_nodes(doc):
        status = str(i.get("status") or "OPEN").upper()
        if status in ("RESOLVED", "REJECTED"):
            continue
        sev = WIZ_SEV.get(str(i.get("severity") or "").lower(), "medium")
        if "vulnerableAsset" in i or ("fixedVersion" in i and "detailedName" in i) or ("hasCisaKevExploit" in i and "name" in i):
            a = i.get("vulnerableAsset") or i.get("asset") or {}
            rid = str(a.get("providerId") or a.get("id") or "")
            cve = str(i.get("name") or "")
            kev = bool(i.get("hasCisaKevExploit"))
            out.append({"engine": "runtime", "rule_id": cve or "WIZ-VULN", "cve": cve if cve.upper().startswith("CVE-") else None,
                        "title": f"{cve} in {i.get('detailedName') or i.get('packageName') or a.get('name') or 'workload'}"[:300],
                        "severity": sev, "file": rid or str(a.get("name") or "cloud"), "line": None, "category": "vulnerability",
                        "provider": str(a.get("cloudPlatform") or a.get("type") or "").lower() or None,
                        "account": str(a.get("subscriptionExternalId") or a.get("accountExternalId") or ""),
                        "resource": {"id": rid, "type": str(a.get("type") or "").lower(), "name": str(a.get("name") or "")},
                        "package": str(i.get("detailedName") or "") or None, "version": str(i.get("version") or "") or None,
                        "fixed_version": str(i.get("fixedVersion") or "") or None, "cvss": i.get("score") or i.get("cvss"),
                        "kev": kev, "exploit_available": bool(i.get("hasExploit")),
                        "remediation": (f"Upgrade to {i['fixedVersion']}." if i.get("fixedVersion") else "Patch or replace the affected package."),
                        "evidence": str(i.get("description") or "")[:300], "reachable": True, "exposure": "internal",
                        "source_tool": "wiz", "external_id": str(i.get("id") or "") or None, "url": i.get("url")})
            continue
        ent = i.get("entitySnapshot") or {}
        rule = i.get("sourceRule") or i.get("control") or {}
        rid = str(ent.get("providerId") or ent.get("id") or "")
        threat = str(i.get("type") or "").upper() == "THREAT_DETECTION" or str(rule.get("__typename") or "").lower().startswith("cloudeventrule")
        out.append({"engine": "runtime" if threat else "cspm", "rule_id": "WIZ-" + str(rule.get("id") or i.get("id") or "issue")[:80],
                    "title": str(i.get("name") or rule.get("name") or "Wiz issue")[:300], "severity": sev,
                    "file": rid or str(ent.get("name") or "cloud"), "line": None, "category": "runtime" if threat else "configuration",
                    "provider": str(ent.get("cloudPlatform") or "").lower() or None, "account": str(ent.get("subscriptionExternalId") or ""),
                    "resource": {"id": rid, "type": str(ent.get("type") or "").lower(), "name": str(ent.get("name") or ""),
                                 "region": ent.get("region")},
                    "evidence": str(i.get("description") or rule.get("description") or "")[:300],
                    "remediation": str(rule.get("resolutionRecommendation") or i.get("resolutionRecommendation") or "")[:600]
                    or "Follow the remediation guidance in Wiz.",
                    "reachable": True, "exposure": "external" if ent.get("hasPublicExposure") or ent.get("publiclyAccessible") else "internal",
                    "source_tool": "wiz", "external_id": str(i.get("id") or "") or None, "url": i.get("url")})
    return out


def _sub(rid: str) -> str:
    m = re.search(r"/subscriptions/([0-9a-fA-F-]{36})", rid or "")
    return m.group(1).lower() if m else ""


def _rtype(rid: str) -> str:
    m = re.search(r"/providers/([^/]+/[^/]+)", rid or "")
    return m.group(1).lower() if m else ""


PARSERS = {"sarif": sarif, "defender": defender, "wiz": wiz, "cyclonedx": cyclonedx, "zap": zap, "trivy": normalize.trivy, "grype": normalize.grype,
           "semgrep": normalize.semgrep, "gitleaks": normalize.gitleaks, "checkov": normalize.checkov, "bandit": normalize.bandit,
           "sonar": sonar}
XML_PARSERS = {"burp": burp}


def parse(content: bytes | str, repo: str, filename: str = "", fmt: str = "auto") -> tuple[str, list[dict]]:
    """Returns (format, findings). Raises ImportError_ with a readable message for anything it cannot read."""
    if isinstance(content, bytes):
        content = content.decode("utf-8-sig", errors="replace")
    if content.lstrip().startswith("<") or fmt in XML_PARSERS:
        root = _xml_safe(content)
        fmt = fmt if fmt in XML_PARSERS else ("burp" if root.tag == "issues" else "")
        if fmt not in XML_PARSERS:
            raise ImportError_("unrecognised XML: supported is the Burp Suite issues export")
        found = XML_PARSERS[fmt](root, repo)
        for f in found:
            f.setdefault("repo", repo)
            f.setdefault("source_tool", fmt)
            f["imported"] = True
        return fmt, [f for f in found if f.get("rule_id") or f.get("title")]
    try:
        doc = json.loads(content)
    except json.JSONDecodeError as e:
        raise ImportError_(f"not valid JSON ({e.msg} at line {e.lineno})") from None
    fmt = detect(doc, filename) if fmt in ("", "auto", None) else fmt
    if fmt not in PARSERS:
        raise ImportError_(f"unsupported format '{fmt}'")
    found = PARSERS[fmt](doc, repo)
    for f in found:
        f.setdefault("repo", repo)
        f.setdefault("source_tool", fmt)
        f["imported"] = True
    return fmt, [f for f in found if f.get("rule_id") or f.get("title")]

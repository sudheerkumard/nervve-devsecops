# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Analyse uploaded SBOMs as one project: licence decisions and known vulnerabilities per component.

Accepts CycloneDX (JSON or XML) and SPDX 2.x JSON, one file, several files, or ZIP archives of them. All
components of the files become one project inventory (deduplicated by package and version), so a product made of
several services or modules gets one licence report.
"""
from __future__ import annotations

import io
import json
import re
import time
import xml.etree.ElementTree as ET  # noqa: S405 - parsed with entity expansion disabled below
import zipfile

from . import learned, license_policy, resolve, sbom, sbom_coverage, vulndb
from .brand import HEADER_CSS, report_footer, report_header

MAX_FILES = 500
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 200 * 1024 * 1024
SBOM_SUFFIX = re.compile(r"(?i)\.(json|xml|cdx|spdx|bom)$")


class SbomError(ValueError):
    pass


def expand(files: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    """Unpack ZIP archives (one level of nesting) and return (name, bytes) for each candidate SBOM file."""
    out, total = [], 0

    def add(name, data):
        nonlocal total
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise SbomError(f"the upload is larger than {MAX_TOTAL_BYTES // (1024 * 1024)} MB")
        if len(out) >= MAX_FILES:
            raise SbomError(f"more than {MAX_FILES} files")
        out.append((name, data))

    def walk(name, data, depth=0):
        if data[:4] == b"PK\x03\x04":
            if depth > 1:
                return
            try:
                z = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile:
                raise SbomError(f"{name}: not a readable ZIP archive") from None
            for info in z.infolist():
                if info.is_dir() or info.file_size > MAX_FILE_BYTES or "__MACOSX" in info.filename:
                    continue
                inner = info.filename
                if inner.lower().endswith(".zip") or SBOM_SUFFIX.search(inner):
                    walk(f"{name}/{inner}", z.read(info), depth + 1)
            return
        if len(data) > MAX_FILE_BYTES:
            raise SbomError(f"{name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
        add(name, data)

    for name, data in files:
        walk(name, data)
    return out


def _spdx_components(doc: dict) -> list[dict]:
    comps = []
    for pkg in doc.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        purl = next((str(x.get("referenceLocator")) for x in pkg.get("externalRefs") or []
                     if isinstance(x, dict) and str(x.get("referenceType", "")).lower() == "purl"), "")
        cpe23 = next((str(x.get("referenceLocator")) for x in pkg.get("externalRefs") or []
                      if isinstance(x, dict) and str(x.get("referenceType", "")).lower().startswith("cpe")), "")
        lic = next((x for x in (pkg.get("licenseConcluded"), pkg.get("licenseDeclared"))
                    if x and str(x).upper() not in ("NOASSERTION", "NONE")), None)
        comps.append({"type": "library", "bom-ref": pkg.get("SPDXID"), "name": pkg.get("name"),
                      "version": pkg.get("versionInfo"), "purl": purl, "cpe": cpe23,
                      "licenses": [{"expression": lic}] if lic else []})
    return comps


def _xml_components(data: bytes) -> list[dict]:
    if b"<!ENTITY" in data or b"<!DOCTYPE" in data:
        raise SbomError("XML SBOMs with DOCTYPE or entity declarations are not accepted")
    root = ET.fromstring(data)  # noqa: S314 - DOCTYPE/entities rejected above
    ns = re.match(r"\{[^}]+\}", root.tag)
    p = ns.group(0) if ns else ""
    if not root.tag.endswith("bom"):
        raise SbomError("XML is not a CycloneDX BOM")
    comps = []
    for c in root.iter(f"{p}component"):
        purl = (c.findtext(f"{p}purl") or "").strip()
        lic = url = None
        for L in c.iter(f"{p}license"):
            url = url or (L.findtext(f"{p}url") or "").strip() or None
            lic = (L.findtext(f"{p}id") or L.findtext(f"{p}name") or "").strip() or None
            if lic:
                break
        if not lic:
            lic = (c.findtext(f"{p}licenses/{p}expression") or "").strip() or None
        entry = {k: v for k, v in (("id", lic), ("url", url)) if v}
        comps.append({"type": c.get("type") or "library", "bom-ref": c.get("bom-ref"), "name": c.findtext(f"{p}name"),
                      "version": c.findtext(f"{p}version"), "purl": purl, "cpe": (c.findtext(f"{p}cpe") or "").strip(),
                      "licenses": [{"license": entry}] if entry else []})
    return comps


def _flatten(items: list) -> list:
    out = []
    for c in items or []:
        if isinstance(c, dict):
            out.append(c)
            out.extend(_flatten(c.get("components")))
    return out


OS_PURL = re.compile(r"^pkg:(deb|rpm|apk)/([^/]+)/([^@?#]+)@([^?#]+)(?:\?([^#]*))?")


def platform_components(raw: list, sbom_name: str) -> list[dict]:
    """Operating-system packages (pkg:deb, pkg:rpm, pkg:apk) and components identified only by CPE (firmware,
    devices, operating systems, native libraries), in the shape the platform matchers use."""
    from urllib.parse import parse_qs, unquote
    out = []
    for c in raw:
        if not isinstance(c, dict):
            continue
        purl = str(c.get("purl") or "")
        m = OS_PURL.match(purl)
        if m:
            kind, ns, name, ver, q = m.groups()
            qs = {k: v[0] for k, v in parse_qs(q or "").items()}
            distro = qs.get("distro") or ns
            if re.match(r"^\d", distro):                     # distro=3.20.3 (Syft for Alpine): the namespace names it
                distro = f"{ns}-{distro}"
            out.append({"ecosystem": "os", "kind": kind, "namespace": ns, "distro": unquote(distro), "name": unquote(name),
                        "version": unquote(ver), "source": qs.get("upstream", unquote(name)).split("@")[0],
                        "purl": purl, "source_sbom": sbom_name, "license": None, "scope": "os"})
            continue
        cpe23 = str(c.get("cpe") or "")
        if not purl and cpe23.startswith("cpe:2.3:"):
            parts = cpe23.split(":")
            if len(parts) >= 6:
                ver = parts[5] if parts[5] not in ("*", "-", "") else str(c.get("version") or "")
                if ver:
                    out.append({"ecosystem": "cpe", "name": c.get("name") or parts[4], "version": ver,
                                "cpe": [f"{parts[2]}:{parts[3]}:{parts[4]}"], "source_sbom": sbom_name,
                                "purl": f"pkg:generic/{parts[4]}@{ver}",
                                "license": None, "scope": "embedded", "component_type": c.get("type")})
    return out


def platform_vulnerabilities(comps: list[dict], project: str) -> list[dict]:
    """Findings for the OS packages and CPE-identified components of an uploaded SBOM."""
    from . import ospkg, platform_scan
    repo = f"sbom:{project}"
    out = []
    by_distro = {}
    for c in comps:
        if c.get("ecosystem") == "os":
            by_distro.setdefault(c["distro"], []).append(c)
    for distro, pkgs in by_distro.items():
        m = re.match(r"^([a-z]+)[-:]?(\d[\w.]*)?$", distro.lower())
        did = {"redhat": "rhel", "amazon": "amzn", "oracle": "ol", "suse": "sles", "opensuse": "opensuse-leap"}.get(
            m.group(1), m.group(1)) if m else distro.lower()
        ver = (m.group(2) if m and m.group(2) else "") or {"bookworm": "12", "bullseye": "11", "buster": "10",
                                                          "trixie": "13"}.get(distro.lower(), "")
        d = {"id": did, "version": ver, "codename": "", "name": f"{did} {ver}".strip(), "family": ospkg.FAMILY.get(did)}
        inv = {"distro": d, "root": "", "kernel": [], "unsupported": [],
               "packages": [{"name": p["name"], "version": p["version"], "source": p["source"], "source_version": p["version"],
                             "arch": None, "file": p["source_sbom"], "kind": p["kind"], "license": None} for p in pkgs]}
        _, fs = platform_scan.os_findings(inv, repo)
        out += fs
    cpe_comps = [{"ecosystem": "binary", "name": c["name"], "version": c["version"], "file": c["source_sbom"],
                  "cpe": c["cpe"], "eol": None, "detection": f"CPE in the SBOM ({c.get('component_type') or 'component'})"}
                 for c in comps if c.get("ecosystem") == "cpe"]
    out += platform_scan.native_findings(cpe_comps, repo)
    return out


def parse(name: str, data: bytes) -> tuple[list[dict], str]:
    """Components (engine shape) and the detected format of one SBOM file."""
    text = data.lstrip()[:1]
    if text == b"<":
        raw, fmt = _xml_components(data), "CycloneDX XML"
        doc = {"components": raw}
    else:
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SbomError(f"{name}: not JSON or XML") from None
        if not isinstance(doc, dict):
            raise SbomError(f"{name}: not an SBOM document")
        if doc.get("bomFormat") == "CycloneDX":
            fmt = f"CycloneDX {doc.get('specVersion') or ''}".strip()
            doc = {**doc, "components": _flatten(doc.get("components"))}
        elif str(doc.get("spdxVersion") or "").startswith("SPDX-"):
            fmt = doc["spdxVersion"]
            doc = {"components": _spdx_components(doc)}
        else:
            raise SbomError(f"{name}: not a CycloneDX or SPDX JSON document")
    comps = resolve._cdx_components(doc, name) + platform_components(doc.get("components") or [], name)
    without_purl = sum(1 for c in doc.get("components") or [] if isinstance(c, dict) and not c.get("purl")
                       and not c.get("cpe") and c.get("type") not in ("application", "operating-system", "file"))
    for c in comps:
        c["source_sbom"] = name
        n = license_policy.normalise(c.get("license"), c.get("license_url"))
        c["license"], c["license_url"] = n["expression"], n["url"]
        if n["how"] and n["how"] != "SBOM":
            c["license_source"] = n["how"]
    if without_purl:
        fmt += f" ({without_purl} components without a package URL are listed in the coverage inventory, not matched)"
    return comps, fmt


def raw_components(name: str, data: bytes) -> list[dict]:
    """Every component of one SBOM file as written, nested components flattened. Used for the coverage inventory."""
    if data.lstrip()[:1] == b"<":
        return _xml_components(data)
    try:
        doc = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return []
    if not isinstance(doc, dict):
        return []
    if doc.get("bomFormat") == "CycloneDX":
        return _flatten(doc.get("components"))
    if str(doc.get("spdxVersion") or "").startswith("SPDX-"):
        return _spdx_components(doc)
    return []


def merge(components: list[dict]) -> list[dict]:
    """One entry per (ecosystem, name, version); keeps every source file and the first known licence."""
    by = {}
    for c in components:
        key = (c["ecosystem"], c["name"].lower() if c["ecosystem"] in ("nuget", "maven") else c["name"], c["version"])
        if key not in by:
            by[key] = {**c, "sources": [c.get("source_sbom")]}
            continue
        b = by[key]
        if c.get("source_sbom") not in b["sources"]:
            b["sources"].append(c.get("source_sbom"))
        if not b.get("license") and c.get("license"):
            b["license"], b["license_source"] = c["license"], c.get("license_source")
        b["license_url"] = b.get("license_url") or c.get("license_url")
    return list(by.values())


def _resolve_licences(comps: list[dict], budget=300, seconds=45) -> int:
    from . import licence_db
    if vulndb.offline():
        return licence_db.fill(comps)
    deadline, n = time.monotonic() + seconds, 0
    for c in comps:
        if c.get("license") or budget <= 0 or time.monotonic() > deadline:
            continue
        budget -= 1
        try:
            lic = vulndb.licence(c)
        except Exception:
            lic = None
        how = "package registry"
        if lic and lic.startswith(("http://", "https://")):          # the registry only has a licence URL
            c["license_url"] = c.get("license_url") or lic
            lic = license_policy.licence_from_url(lic)
            how = "licence URL (package registry)"
        if not lic and c.get("license_url"):
            try:
                lic = license_policy.licence_from_text(vulndb.licence_text(c["license_url"]))
            except Exception:
                lic = None
            how = "licence text at the licence URL"
        if lic:
            c["license"], c["license_source"] = license_policy.normalise(lic)["expression"] or lic, how
            n += 1
    return n + licence_db.fill(comps)


def analyse(project: str, files: list[tuple[str, bytes]], policy: dict | None = None, *, vulnerabilities=True) -> dict:
    """Parse, merge and evaluate. Returns the project record (summary, files, licences, vulnerabilities, sbom)."""
    expanded = expand(files)
    if not expanded:
        raise SbomError("no SBOM files found (upload CycloneDX or SPDX JSON/XML files, or a ZIP of them)")
    parsed, everything, inventory = [], [], []
    for name, data in expanded:
        try:
            comps, fmt = parse(name, data)
            inv = sbom_coverage.classify_all(raw_components(name, data), name)
            learned.learn(comps)                                # remember which ecosystem each name belongs to
            extra = sbom_coverage.learned_components(inv)       # no package URL, but identified from earlier scans
            parsed.append({"file": name, "format": fmt, "components": len(comps) + len(extra),
                           "listed": len(inv), "not_matched": sum(1 for r in inv if r["status"] not in ("scanned", "learned"))})
            everything += comps + extra
            inventory += inv
        except (SbomError, ET.ParseError) as e:
            parsed.append({"file": name, "error": str(e)[:300]})
    comps = merge(everything)
    if not comps and not inventory:
        raise SbomError("the SBOM files contain no components with package URLs; " +
                        "; ".join(f"{p['file']}: {p.get('error') or 'no components'}" for p in parsed)[:600])
    resolved = _resolve_licences(comps)
    platform = [c for c in comps if c.get("ecosystem") in ("os", "cpe")]
    comps_lang = [c for c in comps if c.get("ecosystem") not in ("os", "cpe")]
    with vulndb.scan_intelligence():
        vulns = sbom.match_advisories(comps_lang, repo=f"sbom:{project}") if vulnerabilities else []
        if vulnerabilities and platform:
            vulns += platform_vulnerabilities(platform, project)
        from . import eol
        lifecycle = eol.scan(None, f"sbom:{project}", comps)      # end-of-life frameworks and libraries
        lifecycle += sbom_coverage.container_lifecycle(inventory, f"sbom:{project}")
        status = vulndb.scan_status()
        intel = {"sources": sorted(status["sources"]), "errors": sorted(status["errors"])[:10], "offline": vulndb.offline()}
    lic_rows = license_policy.evaluate_components(
        [{"name": c["name"], "version": c["version"], "purl": c.get("purl"), "license": c.get("license") or "unknown",
          "license_url": c.get("license_url")} for c in comps_lang], policy)
    for row, c in zip(lic_rows, comps_lang):
        row.update(ecosystem=c["ecosystem"], sources=c.get("sources"), license_source=c.get("license_source") or "SBOM"
                   if c.get("license") else None, scope=c.get("scope"), license_url=c.get("license_url"))
    sev = {}
    for v in vulns:
        sev[v.get("severity", "medium")] = sev.get(v.get("severity", "medium"), 0) + 1
    counts = {k: sum(1 for r in lic_rows if r["decision"] == k) for k in ("allow", "review", "deny")}
    by_cat = {}
    for r in lic_rows:
        by_cat[r.get("category") or "unknown"] = by_cat.get(r.get("category") or "unknown", 0) + 1
    return {
        "name": project, "files": parsed, "components": len(comps),
        "summary": {"licence_decisions": counts, "licence_categories": by_cat, "licences_resolved_online": resolved,
                    "vulnerabilities": len(vulns), "vulnerability_severity": sev, "end_of_life": len(lifecycle),
                    "ecosystems": sorted({c["ecosystem"] for c in comps})},
        "inventory": inventory, "coverage": sbom_coverage.summary(inventory), "learning": learned.stats(),
        "licences": lic_rows, "vulnerabilities": vulns, "end_of_life": lifecycle, "intelligence": intel,
        "sbom": sbom.cyclonedx(comps, project),
    }


def _eol_section(rec) -> str:
    rows = rec.get("end_of_life") or []
    if not rows:
        return ""
    body = "".join(f"<tr><td>{_e(f.get('severity'))}</td><td class=mono>{_e(f.get('package'))} {_e(f.get('version'))}</td>"
                   f"<td>{_e(f.get('eol_date') or '')}</td><td>{_e(f.get('fixed_version') or '—')}</td></tr>" for f in rows)
    return ("<h2>End-of-life components</h2><p class=muted>Frameworks and libraries whose release line no longer receives "
            "security fixes (or stops within 180 days). Lifecycle data from endoflife.date.</p><table><tr><th>Severity</th>"
            f"<th>Component</th><th>End of support</th><th>Move to</th></tr>{body}</table>")


def _url_link(u) -> str:
    u = str(u or "")
    if not u.startswith(("http://", "https://")):
        return ""
    return f'<div class=muted><a href="{_e(u)}" rel="noopener noreferrer">licence URL</a></div>'


def _e(x) -> str:
    import html
    return html.escape("" if x is None else str(x), quote=True)


def render_html(rec: dict, organisation: str = "") -> str:
    """Self-contained licence and vulnerability report for one SBOM project, with mitigation steps."""
    from . import __version__, mitigation
    s = rec.get("summary") or {}
    lic = rec.get("licences") or []
    vul = sorted(rec.get("vulnerabilities") or [],
                 key=lambda v: ("critical", "high", "medium", "low", "info").index(v.get("severity", "medium"))
                 if v.get("severity") in ("critical", "high", "medium", "low", "info") else 5)
    order = {"deny": 0, "review": 1, "allow": 2}
    lic = sorted(lic, key=lambda r: (order.get(r.get("decision"), 3), str(r.get("package"))))
    d = s.get("licence_decisions") or {}
    sev = s.get("vulnerability_severity") or {}
    chip = lambda t, c: f'<span class="chip {c}">{_e(t)}</span>'  # noqa: E731
    dc = {"deny": "bad", "review": "warn", "allow": "ok"}
    files = "".join(f"<tr><td class=mono>{_e(f['file'])}</td><td>{_e(f.get('format') or '')}</td>"
                    f"<td>{_e(f.get('components', ''))}</td><td class=bad-t>{_e(f.get('error') or '')}</td></tr>"
                    for f in rec.get("files") or [])
    lic_rows = "".join(
        f"<tr><td class=mono>{_e(r.get('package'))}{_in_projects(r)}</td><td>{_e(r.get('version'))}</td><td class=mono>{_e(r.get('expression'))}"
        f"{'<div class=muted>from ' + _e(r['license_source']) + '</div>' if r.get('license_source') not in (None, 'SBOM') else ''}"
        f"{_url_link(r.get('license_url'))}</td>"
        f"<td>{chip(r.get('decision'), dc.get(r.get('decision'), ''))}</td><td>{_e((r.get('category') or '').replace('_', ' '))}</td>"
        f"<td>{_e(r.get('reason'))}<div class=muted><b>Obligations:</b> {_e(r.get('obligations'))}</div>"
        f"<div><b>Action:</b> {_e(r.get('action'))}</div></td></tr>" for r in lic)
    vul_rows = []
    for v in vul:
        g = mitigation.guidance(v)
        steps = "".join(f"<li>{_e(x)}</li>" for x in g["steps"])
        vul_rows.append(
            f"<tr><td>{chip(v.get('severity'), {'critical': 'bad', 'high': 'bad', 'medium': 'warn'}.get(v.get('severity'), ''))}</td>"
            f"<td class=mono>{_e(v.get('package'))}@{_e(v.get('version'))}{_in_projects(v)}</td><td class=mono>{_e(v.get('cve') or v.get('advisory'))}"
            f"{' · KEV' if v.get('kev') else ''}</td><td>{_e(v.get('title'))}</td><td>{_e(v.get('fixed_version') or 'no fix published')}</td>"
            f"<td><ol>{steps}</ol><div class=muted>Verify: {_e(g['verify'])}</div></td></tr>")
    gen = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    return f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>SBOM report — {_e(rec.get('name'))}</title>
<style>body{{font:13px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#0f172a;margin:28px;max-width:1400px}}
h1{{font-size:22px;margin:0}}h2{{font-size:16px;margin:26px 0 8px;border-bottom:2px solid #e2e8f0;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;table-layout:fixed}}th,td{{border-bottom:1px solid #e2e8f0;padding:6px 8px;text-align:left;
vertical-align:top;word-break:break-word}}th{{background:#f8fafc;font-size:11px;text-transform:uppercase;letter-spacing:.04em}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}.muted{{color:#64748b;font-size:12px;margin-top:3px}}
.chip{{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;border:1px solid #cbd5e1}}
.ok{{background:#ecfdf5;color:#047857}}.warn{{background:#fffbeb;color:#b45309}}.bad{{background:#fef2f2;color:#b91c1c}}
.bad-t{{color:#b91c1c}}.kpis{{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}}.kpi{{border:1px solid #e2e8f0;border-radius:8px;
padding:10px 14px;min-width:150px}}.kpi b{{font-size:22px;display:block}}ol{{margin:0;padding-left:18px}}
{HEADER_CSS}
*{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@media print{{body{{margin:10mm}}tr{{break-inside:avoid}}}}</style></head><body>
{report_header('SBOM licence and vulnerability report', rec.get('name') or '')}
<div class=muted>{_e(organisation)} · generated {gen} · RAT Flea DevSec {__version__} · {rec.get('components', 0)} components ·
ecosystems {_e(', '.join(s.get('ecosystems') or []))}</div>
<div class=kpis><div class=kpi><b>{d.get('deny', 0)}</b>licences denied</div><div class=kpi><b>{d.get('review', 0)}</b>licences to review</div>
<div class=kpi><b>{d.get('allow', 0)}</b>licences allowed</div><div class=kpi><b>{sev.get('critical', 0) + sev.get('high', 0)}</b>critical/high vulnerabilities</div>
<div class=kpi><b>{s.get('vulnerabilities', 0)}</b>vulnerabilities in total</div></div>
{_projects_section(rec)}
<h2>SBOM files analysed</h2><table><colgroup><col style="width:45%"><col style="width:20%"><col style="width:10%"><col></colgroup>
<tr><th>File</th><th>Format</th><th>Components</th><th>Problem</th></tr>{files}</table>
<h2>Licence findings</h2><p class=muted>Each component's licence is checked against the SPDX licence policy. Licences missing from the
SBOM were looked up in the package registry where possible. This is triage guidance, not legal advice.</p>
<table><colgroup><col style="width:22%"><col style="width:8%"><col style="width:12%"><col style="width:8%"><col style="width:10%"><col></colgroup>
<tr><th>Package</th><th>Version</th><th>Licence</th><th>Decision</th><th>Category</th><th>Reason, obligations and action</th></tr>{lic_rows}</table>
<h2>Known vulnerabilities</h2>{'' if vul_rows else '<p>No known vulnerabilities were found for these component versions in the advisory sources used.</p>'}
{'<table><colgroup><col style="width:7%"><col style="width:17%"><col style="width:12%"><col style="width:22%"><col style="width:9%"><col></colgroup><tr><th>Severity</th><th>Component</th><th>Advisory</th><th>Title</th><th>Fixed in</th><th>Mitigation steps</th></tr>' + ''.join(vul_rows) + '</table>' if vul_rows else ''}
{_eol_section(rec)}
<p class=muted>Advisory sources: {_e(', '.join((rec.get('intelligence') or {}).get('sources') or []) or 'none reachable')}.
{_e('; '.join((rec.get('intelligence') or {}).get('errors') or []))}</p>
{report_footer()}
</body></html>"""


def to_csv(rec: dict) -> str:
    def q(v):                                  # a cell that starts with = + - @ would run as a formula in Excel
        t = str("" if v is None else v)
        return '"' + ("'" + t if t[:1] in ("=", "+", "-", "@") else t).replace('"', '""') + '"'

    lines = [",".join(["type", "package", "version", "licence", "decision", "category", "severity", "advisory",
                       "fixed_version", "reason", "obligations", "action", "sbom_files", "projects"])]
    for r in rec.get("licences") or []:
        lines.append(",".join(q(x) for x in ["licence", r.get("package"), r.get("version"), r.get("expression"),
                                             r.get("decision"), r.get("category"), "", "", "", r.get("reason"),
                                             r.get("obligations"), r.get("action"), "; ".join(r.get("sources") or []),
                                             "; ".join(r.get("projects") or [])]))
    from . import mitigation
    for v in rec.get("vulnerabilities") or []:
        lines.append(",".join(q(x) for x in ["vulnerability", v.get("package"), v.get("version"), "", "", "",
                                             v.get("severity"), v.get("cve") or v.get("advisory"), v.get("fixed_version"),
                                             v.get("title"), "", mitigation.as_text(v), "",
                                             "; ".join(v.get("projects") or [])]))
    for v in rec.get("end_of_life") or []:
        lines.append(",".join(q(x) for x in ["end-of-life", v.get("package"), v.get("version"), "", "", "",
                                             v.get("severity"), v.get("rule_id"), v.get("fixed_version"),
                                             v.get("title"), "", mitigation.as_text(v), "",
                                             "; ".join(v.get("projects") or [])]))
    for r in rec.get("inventory") or []:                 # listed but not matched: the reader sees what is not covered, and why
        if r.get("status") not in ("scanned", "learned"):
            lines.append(",".join(q(x) for x in ["coverage-gap", r.get("name"), r.get("version"), "", "", r.get("ecosystem"), "", r.get("status"),
                                                 "", r.get("reason"), "", r.get("next_step"), r.get("sbom_file"), r.get("project") or ""]))
    return "\r\n".join(lines)


def combine(records: list[dict], title: str = "") -> dict:
    """One record for several SBOM projects: each component, licence decision, vulnerability and end-of-life entry
    once, with the projects it appears in, plus a per-project summary. Renders with render_html / to_csv."""
    names = [r.get("name") or "?" for r in records]
    lic, vul, life, files, comps = {}, {}, {}, [], {}
    inventory = []
    for r in records:
        pn = r.get("name") or "?"
        files += [{**f, "file": f"{pn} / {f.get('file')}"} for f in r.get("files") or []]
        for x in r.get("licences") or []:
            k = (x.get("component") or x.get("package"), x.get("version"))
            e = lic.setdefault(k, {**x, "projects": []})
            if pn not in e["projects"]:
                e["projects"].append(pn)
        for x in r.get("vulnerabilities") or []:
            k = (x.get("package"), x.get("version"), x.get("cve") or x.get("advisory") or x.get("title"))
            e = vul.setdefault(k, {**x, "projects": []})
            if pn not in e["projects"]:
                e["projects"].append(pn)
        for x in r.get("end_of_life") or []:
            k = (x.get("package"), x.get("version"), x.get("rule_id"))
            e = life.setdefault(k, {**x, "projects": []})
            if pn not in e["projects"]:
                e["projects"].append(pn)
        for c in (r.get("sbom") or {}).get("components") or []:
            comps.setdefault(c.get("purl") or (c.get("name"), c.get("version")), c)
        inventory += [{**row, "project": pn} for row in r.get("inventory") or []]
    lic_rows, vulns, eol_rows = list(lic.values()), list(vul.values()), list(life.values())
    sev, counts, by_cat = {}, {k: 0 for k in ("allow", "review", "deny")}, {}
    for v in vulns:
        sev[v.get("severity", "medium")] = sev.get(v.get("severity", "medium"), 0) + 1
    for x in lic_rows:
        counts[x.get("decision")] = counts.get(x.get("decision"), 0) + 1
        by_cat[x.get("category") or "unknown"] = by_cat.get(x.get("category") or "unknown", 0) + 1
    per_project = []
    for r in records:
        s = r.get("summary") or {}
        per_project.append({"name": r.get("name"), "files": len(r.get("files") or []), "components": r.get("components", 0),
                            "licence_decisions": s.get("licence_decisions") or {},
                            "vulnerability_severity": s.get("vulnerability_severity") or {},
                            "end_of_life": s.get("end_of_life", 0), "uploaded_at": r.get("uploaded_at")})
    intel_sources = sorted({x for r in records for x in (r.get("intelligence") or {}).get("sources") or []})
    eco = sorted({e for r in records for e in (r.get("summary") or {}).get("ecosystems") or []})
    name = title or f"{len(records)} projects: " + ", ".join(names)[:160]
    base = records[0].get("sbom") or {} if records else {}
    return {
        "name": name, "combined": True, "projects": per_project, "files": files, "components": len(lic_rows),
        "summary": {"licence_decisions": counts, "licence_categories": by_cat, "vulnerabilities": len(vulns),
                    "vulnerability_severity": sev, "end_of_life": len(eol_rows), "ecosystems": eco},
        "inventory": inventory, "coverage": sbom_coverage.summary(inventory), "source_projects": records,
        "licences": lic_rows, "vulnerabilities": vulns, "end_of_life": eol_rows,
        "intelligence": {"sources": intel_sources, "errors": []},
        "sbom": {**{k: v for k, v in base.items() if k != "components"}, "components": list(comps.values()),
                 "metadata": {**(base.get("metadata") or {}), "component": {"type": "application", "name": name}}},
    }


def _projects_section(rec) -> str:
    if not rec.get("combined"):
        return ""
    rows = "".join(
        f"<tr><td>{_e(p['name'])}</td><td>{p['files']}</td><td>{p['components']}</td>"
        f"<td>{(p['licence_decisions'] or {}).get('deny', 0)} / {(p['licence_decisions'] or {}).get('review', 0)} / "
        f"{(p['licence_decisions'] or {}).get('allow', 0)}</td>"
        f"<td>{(p['vulnerability_severity'] or {}).get('critical', 0)} / {(p['vulnerability_severity'] or {}).get('high', 0)} / "
        f"{(p['vulnerability_severity'] or {}).get('medium', 0)} / {(p['vulnerability_severity'] or {}).get('low', 0)}</td>"
        f"<td>{p['end_of_life']}</td></tr>" for p in rec.get("projects") or [])
    return ("<h2>Projects in this report</h2><p class=muted>Components that appear in several projects are listed once "
            "below, with the projects that use them.</p><table><tr><th>Project</th><th>Files</th><th>Components</th>"
            "<th>Licences deny / review / allow</th><th>Vulnerabilities critical / high / medium / low</th>"
            f"<th>End of life</th></tr>{rows}</table>")


def _in_projects(r) -> str:
    return f"<div class=muted>in {_e(', '.join(r['projects']))}</div>" if r.get("projects") else ""

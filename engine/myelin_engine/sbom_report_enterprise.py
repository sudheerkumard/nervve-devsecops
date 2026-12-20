# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Software bill of materials report written as a document a customer can be sent.

One self-contained HTML file (no scripts needed) that prints to a paginated A4 PDF from any browser: cover, document
control, summary, scope and method, component inventory, vulnerabilities with the fix for each, licences, end of life,
limitations and sign-off. The summary is written as plain sentences from the data, the way an analyst would write it,
and the layout is deliberately quiet: no dashboards, no icons, no colour used to carry meaning on its own.

audience="external" is the edition a supplier or the owner hands to *their* customer: internal file names are left out and the wording addresses an outside reader.
"""
import hashlib
import html
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import __version__, mitigation
from .brand import logo_svg

SEV = ("critical", "high", "medium", "low", "info")
PRODUCT = "RAT Flea DevSec"
SITE = "github.com/sudheerkumard/nervve-devsecops"
ECO = {"maven": "Java (Maven)", "npm": "JavaScript (npm)", "pypi": "Python (PyPI)", "nuget": ".NET (NuGet)", "golang": "Go",
       "gem": "Ruby (RubyGems)", "cargo": "Rust (crates.io)", "composer": "PHP (Composer)", "deb": "Debian packages",
       "rpm": "RPM packages", "apk": "Alpine packages", "cocoapods": "CocoaPods", "swift": "Swift packages", "generic": "Other",
       "os": "Operating system packages", "cpe": "Platform components"}


def _e(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _n(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _css(x: str) -> str:
    return "".join(ch for ch in str(x) if ch.isalnum() or ch in " .,-·—'") [:80]


def _sev_rank(s):
    return SEV.index(s) if s in SEV else len(SEV)


def _summary_paragraphs(name, n_comp, eco, vul, sev, kev, fixable, lic, d, eol, files) -> list[str]:
    ecos = [ECO.get(e, e) for e in eco]
    p = [f"We read {_n(files, 'software bill of materials file')} for <b>{_e(name)}</b>. Together they list "
         f"<b>{_n(n_comp, 'component')}</b>" + (f" from {_n(len(ecos), 'ecosystem')} ({_e(', '.join(ecos))})." if ecos else ".")]
    if not vul:
        p.append("We found no published vulnerabilities for the versions listed. That is a statement about the advisory "
                 "sources available on the day of the check, and it can change when a new advisory appears, so the check "
                 "should be repeated regularly.")
    else:
        top = sev.get("critical", 0) + sev.get("high", 0)
        s = f"We matched <b>{_n(len(vul), 'known vulnerability', 'known vulnerabilities')}</b> to the listed versions"
        s += (f", of which <b>{top}</b> {'is' if top == 1 else 'are'} rated critical or high." if top
              else "; none is rated critical or high.")
        if kev:
            s += (f" <b>{_n(kev, 'issue')}</b> appear{'s' if kev == 1 else ''} on the CISA list of vulnerabilities known to be "
                  "exploited in attacks, and should be dealt with first.")
        p.append(s)
        if fixable:
            p.append(f"A fixed version has been published for {fixable} of the {len(vul)}. For those, upgrading the package is "
                     "the remedy, and the steps are in section 5.")
    needs = d.get("deny", 0) + d.get("review", 0)
    if needs:
        p.append(f"On licences, <b>{d.get('deny', 0)}</b> {'is' if d.get('deny', 0) == 1 else 'are'} not allowed by the licence "
                 f"policy and <b>{d.get('review', 0)}</b> need{'s' if d.get('review', 0) == 1 else ''} a decision from someone "
                 "responsible for legal or procurement. Section 6 lists them with the obligations each licence carries.")
    else:
        p.append("Every component with a known licence is allowed by the licence policy that was applied.")
    if eol:
        p.append(f"{_n(eol, 'component')} belong to a release line that no longer receives security fixes, or will stop within six "
                 "months (section 7).")
    return p


def _projects_table(rec) -> str:
    if not rec.get("combined"):
        return ""
    rows = "".join(
        f"<tr><td>{_e(p['name'])}</td><td>{p['components']:,}</td>"
        f"<td>{(p.get('licence_decisions') or {}).get('deny', 0)} / {(p.get('licence_decisions') or {}).get('review', 0)}</td>"
        f"<td>{sum((p.get('vulnerability_severity') or {}).get(k, 0) for k in ('critical', 'high'))} / {(p.get('vulnerability_severity') or {}).get('medium', 0)} / {(p.get('vulnerability_severity') or {}).get('low', 0)}</td>"
        f"<td>{p.get('end_of_life', 0)}</td></tr>" for p in rec.get("projects") or [])
    return ("<h3>Projects in this report</h3><p>This report combines several projects. A component used by more than one is listed "
            "once, with the projects that use it.</p><table><tr><th>Project</th><th>Components</th><th>Licences not allowed / to decide</th>"
            f"<th>Vulnerabilities critical or high / medium / low</th><th>End of life</th></tr>{rows}</table>")


def _used_by(r) -> str:
    return f"<div class='muted'>in {_e(', '.join(r['projects']))}</div>" if r.get("projects") else ""


def _actions(vul, sev, kev, lic, d, eol) -> list[str]:
    a = []
    kv = [v for v in vul if v.get("kev")]
    if kv:
        pk = ", ".join(sorted({f"{v.get('package')} {v.get('version')}" for v in kv})[:4])
        a.append(f"Update the components with known-exploited vulnerabilities first: {_e(pk)}.")
    top = [v for v in vul if v.get("severity") in ("critical", "high") and not v.get("kev") and v.get("fixed_version")]
    if top:
        a.append(f"Upgrade the {len(top)} component{'s' if len(top) != 1 else ''} with a critical or high vulnerability that already has a fixed release.")
    nofix = [v for v in vul if v.get("severity") in ("critical", "high") and not v.get("fixed_version")]
    if nofix:
        a.append(f"For the {len(nofix)} critical or high issue{'s' if len(nofix) != 1 else ''} with no fixed release, record who owns "
                 "the risk, apply the mitigation given in section 5 and set a date to check again.")
    if d.get("deny"):
        a.append("Replace or obtain permission to use the components whose licence the policy does not allow.")
    if d.get("review"):
        a.append("Ask the person responsible for legal or procurement to decide on the licences marked for review.")
    if eol:
        a.append("Plan the move off components that are past, or close to, end of support.")
    if not a:
        a.append("No action is needed now. Repeat the check when dependencies change, and at least monthly.")
    a.append("Keep the bill of materials with the release it describes, and produce a new one for every release.")
    return a


CSS = """
:root{--ink:#1b1b1a;--ink2:#55544f;--mute:#8a8983;--line:#dedcd4;--base:#c4c2b8;--brand:#0b2a4a;--accent:#1f5fa8}
*{box-sizing:border-box}
body{font-family:Georgia,"Times New Roman",serif;color:var(--ink);margin:0;background:#ecebe6;font-size:13.5px;line-height:1.55}
.sans,table,th,.cover,.bar-print,.toc,h2,h3,.tag,.kv th,.foot{font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
.sheet{max-width:860px;margin:18px auto;background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.12);padding:46px 58px}
.cover{max-width:860px;margin:18px auto 0;background:var(--brand);color:#fff;min-height:1080px;padding:58px;position:relative;display:flex;flex-direction:column}
.cover .brand{display:flex;align-items:center;gap:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;font-size:13px}
.cover .kind{margin-top:190px;color:#a9c8ee;letter-spacing:.18em;font-size:12px;font-weight:700;text-transform:uppercase}
.cover h1{font-size:36px;line-height:1.18;margin:12px 0 10px;font-weight:700}
.cover .cust{display:block;font-size:19px;font-weight:500;color:#d3e4f8;margin-bottom:6px}
.cover .sub{font-size:16px;color:#d3e4f8;margin:0;max-width:560px}
.cover .meta{margin-top:auto;display:grid;grid-template-columns:1fr 1fr;gap:16px 40px;border-top:1px solid rgba(255,255,255,.28);padding-top:22px}
.cover .meta i{display:block;font-style:normal;color:#93bbe9;font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.cover .meta b{font-weight:600;font-size:14px;word-break:break-word}
.cover .cls{position:absolute;bottom:20px;left:58px;right:58px;font-size:11px;color:#93bbe9;display:flex;justify-content:space-between}
h2{font-size:20px;margin:0 0 6px;color:var(--brand);padding-top:4px}
h2 .no{color:var(--accent);margin-right:10px}
h3{font-size:14.5px;margin:22px 0 6px;color:var(--brand)}
p{margin:0 0 10px} .lede{color:var(--ink2)}
section{margin-bottom:32px} section.pb{break-before:page}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink2);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.04em;border-bottom:1px solid var(--base)}
.kv th{width:180px;text-transform:none;font-size:12.5px;letter-spacing:0;border-bottom:1px solid var(--line)}
.mono,code{font-family:ui-monospace,Consolas,"Courier New",monospace;font-size:11.5px;word-break:break-all}
.muted{color:var(--ink2);font-size:12px}
.tag{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.03em;text-transform:uppercase;padding:0 6px;border:1px solid var(--base);border-radius:3px;color:var(--ink)}
.tag.sev-critical,.tag.sev-high{border-color:#8f1f1f;color:#8f1f1f}.tag.sev-medium{border-color:#8a5a00;color:#8a5a00}
.figures{display:grid;grid-template-columns:repeat(4,1fr);gap:0;border:1px solid var(--line);margin:14px 0 18px}
.figures div{padding:10px 14px;border-right:1px solid var(--line)} .figures div:last-child{border-right:0}
.figures b{display:block;font-size:24px;font-family:system-ui,sans-serif;font-weight:600}
.figures span{font-family:system-ui,sans-serif;font-size:11.5px;color:var(--ink2)}
ol.actions{padding-left:20px} ol.actions li{margin:5px 0}
.fixlist{margin:4px 0 0 18px;padding:0} .fixlist li{margin:2px 0}
.item{border-top:1px solid var(--line);padding:12px 0;break-inside:avoid}
.item h4{margin:0 0 4px;font-family:system-ui,sans-serif;font-size:13.5px}
.item .sans{font-size:12.5px}
.toc a{display:flex;gap:10px;color:var(--ink);text-decoration:none;padding:5px 0;border-bottom:1px dotted var(--base)}
.toc a b{width:26px;color:var(--accent)}
.sig{break-inside:avoid;display:grid;grid-template-columns:1fr 1fr;gap:34px;margin-top:34px}
.sig div{border-top:1px solid var(--ink);padding-top:6px;font-size:12px;color:var(--ink2);font-family:system-ui,sans-serif}
.foot{margin-top:30px;padding-top:12px;border-top:2px solid var(--brand);font-size:12px;color:var(--ink2)}
a{color:var(--accent)}
.bar-print{max-width:860px;margin:14px auto 0;display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--ink2)}
.bar-print button{font:inherit;border:1px solid var(--base);background:#fff;border-radius:6px;padding:7px 14px;cursor:pointer;color:var(--ink)}
@media print{
  body{background:#fff;font-size:10.5pt}.bar-print{display:none}
  .cover{margin:0;max-width:none;min-height:297mm;height:297mm;break-after:page}
  .sheet{margin:0;max-width:none;box-shadow:none;padding:0}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  h2,h3{break-after:avoid}tr,.figures div{break-inside:avoid}
}
@media(max-width:760px){.sheet,.cover{padding:24px}.figures{grid-template-columns:repeat(2,1fr)}}
"""


def render(rec: dict, *, issuer: str = "", prepared_for: str = "", classification: str = "Confidential",
           audience: str = "internal", title: str = "Software Bill of Materials Report", reviewer: str = "", now=None) -> str:
    external = audience == "external"
    now = now or datetime.now(timezone.utc)
    when = now.strftime("%d %B %Y")
    name = rec.get("name") or "software"
    s = rec.get("summary") or {}
    d = s.get("licence_decisions") or {}
    sev = s.get("vulnerability_severity") or {}
    eco = s.get("ecosystems") or []
    vul = sorted(rec.get("vulnerabilities") or [], key=lambda v: (_sev_rank(v.get("severity")), not v.get("kev"), str(v.get("package"))))
    lic = rec.get("licences") or []
    eol = rec.get("end_of_life") or []
    files = rec.get("files") or []
    n_comp = rec.get("components", len(lic))
    kev = sum(1 for v in vul if v.get("kev"))
    fixable = sum(1 for v in vul if v.get("fixed_version"))
    intel = rec.get("intelligence") or {}
    rid = "SB-" + now.strftime("%Y%m%d") + "-" + hashlib.sha256(f"{name}{n_comp}{now.isoformat()}".encode()).hexdigest()[:6].upper()
    cls = _css(classification)
    customer = issuer or ""
    edition = "External edition: for distribution to third parties" if external else "Internal edition"
    paras = _summary_paragraphs(name, n_comp, eco, vul, sev, kev, fixable, lic, d, len(eol), len([f for f in files if not f.get("error")]) or len(files))
    actions = _actions(vul, sev, kev, lic, d, len(eol))
    toc = [("1", "Document control", "doc"), ("2", "Summary", "sum"), ("3", "Scope and method", "scope"),
           ("4", "Component inventory", "inv"), ("5", "Vulnerabilities", "vul"), ("6", "Licences", "lic"),
           ("7", "End of life", "eol"), ("8", "Limitations", "lim"), ("A", "Appendix: all licences", "app")]

    # ------------------------------------------------------------------ inventory by ecosystem
    by_eco = defaultdict(list)
    for r in lic:
        by_eco[r.get("ecosystem") or "generic"].append(r)
    inv_sum = "".join(f"<tr><td>{_e(ECO.get(k, k))}</td><td>{len(v):,}</td></tr>" for k, v in sorted(by_eco.items(), key=lambda kv: -len(kv[1])))
    inv_rows = "".join(
        f"<tr><td class='mono'>{_e(r.get('package'))}{_used_by(r)}</td><td class='mono'>{_e(r.get('version'))}</td>"
        f"<td>{_e(ECO.get(r.get('ecosystem'), r.get('ecosystem') or ''))}</td><td class='mono'>{_e(r.get('expression') or 'not declared')}</td></tr>"
        for r in sorted(lic, key=lambda r: (str(r.get("ecosystem")), str(r.get("package")).lower())))
    shown_inv = inv_rows if len(lic) <= 1500 else "".join(inv_rows.split("</tr>")[:1500]) + "</tr>"
    inv_note = "" if len(lic) <= 1500 else f"<p class='muted'>The first 1,500 of {len(lic):,} components are shown. The complete list is in the CycloneDX file that accompanies this report.</p>"

    # ------------------------------------------------------------------ vulnerabilities
    items = []
    for v in vul:
        g = mitigation.guidance(v)
        fx = v.get("fixed_version")
        if fx:
            st = [f"Raise {v.get('package')} to {fx} or later in the dependency file, and rebuild.",
                  "Run the tests, because a version change can alter behaviour.",
                  "Generate a new bill of materials for the release and keep it with the release."]
        else:
            st = ["No fixed release has been published. Check whether the vulnerable feature is used, and disable or restrict it if it is.",
                  "Record who owns the risk and a date to look again, or move to a maintained alternative."]
        g = {"steps": st, "verify": "Scan the rebuilt software again and confirm this advisory no longer appears."}
        steps = "".join(f"<li>{_e(x)}</li>" for x in g["steps"])
        ident = v.get("cve") or v.get("advisory") or "advisory"
        flags = " · listed as exploited in attacks" if v.get("kev") else ""
        items.append(
            f"<div class='item'><h4><span class='tag sev-{_e(v.get('severity'))}'>{_e(v.get('severity'))}</span> "
            f"{_e(v.get('package'))} {_e(v.get('version'))} <span class='muted'>({_e(ident)}{flags})</span></h4>{_used_by(v)}"
            f"<div class='sans'>{_e(v.get('title') or '')}</div>"
            f"<div class='sans muted' style='margin-top:3px'>Fixed in: <b>{_e(v.get('fixed_version') or 'no fixed release published')}</b></div>"
            f"<ol class='fixlist sans'>{steps}</ol><div class='muted sans' style='margin-top:3px'>How to confirm: {_e(g['verify'])}</div></div>")
    vul_html = "".join(items) if items else "<p>No known vulnerabilities were found for the versions listed.</p>"

    # ------------------------------------------------------------------ licences needing a decision
    order = {"deny": 0, "review": 1, "allow": 2}
    attn = [r for r in lic if r.get("decision") in ("deny", "review")]
    attn.sort(key=lambda r: (order.get(r.get("decision"), 3), str(r.get("package"))))
    lic_rows = "".join(
        f"<tr><td class='mono'>{_e(r.get('package'))} {_e(r.get('version'))}</td><td class='mono'>{_e(r.get('expression'))}</td>"
        f"<td>{_e('Not allowed' if r.get('decision') == 'deny' else 'Decision needed')}</td>"
        f"<td>{_e(r.get('reason'))}<div class='muted'>Obligations: {_e(r.get('obligations'))}</div><div class='muted'>Action: {_e(r.get('action'))}</div></td></tr>"
        for r in attn)
    cats = Counter((r.get("category") or "unknown").replace("_", " ") for r in lic)
    cat_txt = ", ".join(f"{n:,} {c}" for c, n in cats.most_common(5))
    cat_sent = (f"By category, the components fall into: {cat_txt}." if cat_txt else "No licence information was available.")
    app_rows = "".join(
        f"<tr><td class='mono'>{_e(r.get('package'))}</td><td class='mono'>{_e(r.get('version'))}</td><td class='mono'>{_e(r.get('expression'))}</td>"
        f"<td>{_e({'allow': 'Allowed', 'review': 'Decision needed', 'deny': 'Not allowed'}.get(r.get('decision'), ''))}</td></tr>"
        for r in sorted(lic, key=lambda r: (order.get(r.get("decision"), 3), str(r.get("package")))))

    eol_html = ("<p>No component belongs to a release line that has stopped receiving security fixes.</p>" if not eol else
                "<p>These components belong to a release line that no longer receives security fixes, or will stop within 180 days. "
                "Lifecycle dates come from the public lifecycle register at endoflife.date.</p><table><tr><th>Component</th><th>Support ends</th>"
                "<th>Move to</th></tr>" + "".join(
                    f"<tr><td class='mono'>{_e(f.get('package'))} {_e(f.get('version'))}</td><td>{_e(f.get('eol_date') or '')}</td>"
                    f"<td>{_e(f.get('fixed_version') or 'a supported release')}</td></tr>" for f in eol) + "</table>")
    src_lines = "" if external else "".join(f"<tr><td class='mono'>{_e(f.get('file'))}</td><td>{_e(f.get('format') or '')}</td><td>{_e(f.get('components', ''))}</td>"
                                           f"<td>{_e(f.get('error') or '')}</td></tr>" for f in files)
    srcs = ", ".join(intel.get("sources") or []) or "none could be reached when the check ran"
    prep_for = prepared_for or customer or "—"

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)} — {_e(name)}</title><style>{CSS}
@page{{size:A4;margin:16mm 14mm 18mm;
  @bottom-left{{content:"{PRODUCT} · {cls}";font-size:8pt;color:#8a8983;font-family:system-ui,sans-serif}}
  @bottom-right{{content:"Page " counter(page) " of " counter(pages);font-size:8pt;color:#8a8983;font-family:system-ui,sans-serif}}}}
@page :first{{margin:0;@bottom-left{{content:none}}@bottom-right{{content:none}}}}
</style></head><body>
<div class="bar-print"><span>{_e(edition)}</span><button onclick="window.print()">Download PDF / print</button></div>
<div class="cover">
  <div class="brand">{logo_svg(52)}<div><div>{PRODUCT}</div></div></div>
  <div class="kind">{_e(title)}</div>
  <h1>{f'<span class="cust">{_e(customer)}</span>' if customer else ""}{_e(name)}</h1>
  <p class="sub">What the software is made of, which parts have known security problems, and what the licences require.</p>
  <div class="meta">
    <div><i>Prepared for</i><b>{_e(prep_for)}</b></div><div><i>Prepared by</i><b>{PRODUCT}</b></div>
    <div><i>Report date</i><b>{when}</b></div><div><i>Reference</i><b class="mono">{rid}</b></div>
    <div><i>Components</i><b>{n_comp:,}</b></div><div><i>Classification</i><b>{_e(classification)}</b></div>
  </div>
  <div class="cls"><span>{_e(classification)} · {_e('External edition' if external else 'Internal edition')}</span><span>{PRODUCT} · {SITE}</span></div>
</div>
<div class="sheet">
<section id="doc"><h2><span class="no">1</span>Document control</h2>
<table class="kv">
<tr><th>Document</th><td>{_e(title)}: {_e(name)}</td></tr><tr><th>Reference</th><td class="mono">{rid}</td></tr>
<tr><th>Version</th><td>1.0, issued {when}</td></tr><tr><th>Classification</th><td>{_e(classification)}</td></tr>
<tr><th>Edition</th><td>{_e(edition)}</td></tr><tr><th>Prepared for</th><td>{_e(prep_for)}</td></tr>
{f'<tr><th>Software owner</th><td>{_e(customer)}</td></tr>' if customer and prepared_for and prepared_for != customer else ''}
<tr><th>Prepared with</th><td>{PRODUCT} {__version__}</td></tr>
<tr><th>Reviewer</th><td>{_e(reviewer) or 'To be named by the software owner before this report is issued'}</td></tr>
</table>
<h3>Contents</h3><div class="toc">{''.join(f'<a href="#{a}"><b>{n}</b>{_e(t)}</a>' for n, t, a in toc)}</div></section>

<section id="sum" class="pb"><h2><span class="no">2</span>Summary</h2>
{''.join(f'<p>{x}</p>' for x in paras)}
<div class="figures"><div><b>{n_comp:,}</b><span>components</span></div><div><b>{len(vul):,}</b><span>known vulnerabilities</span></div>
<div><b>{sev.get('critical', 0) + sev.get('high', 0):,}</b><span>critical or high</span></div><div><b>{d.get('deny', 0) + d.get('review', 0):,}</b><span>licences needing attention</span></div></div>
<h3>What to do first</h3><ol class="actions">{''.join(f'<li>{a}</li>' for a in actions)}</ol></section>

<section id="scope"><h2><span class="no">3</span>Scope and method</h2>
<p>This report covers the components named in the bill of materials supplied for <b>{_e(name)}</b>. It does not examine the
software's own source code, its configuration, or how it is deployed. A separate application security assessment covers those.</p>
<p>The bill of materials was read, duplicate entries were merged, and each component was identified by its package URL. Each
name and version was then compared with published security advisories, the list of vulnerabilities known to be exploited in
attacks (CISA KEV), and the public lifecycle register. Each declared licence was checked against the licence policy in force
for the owner. Where an entry did not state a licence, the package registry was asked for it and the report says so.</p>
<table class="kv"><tr><th>Advisory sources used</th><td>{_e(srcs)}</td></tr>
<tr><th>Check run</th><td>{now.strftime('%d %B %Y, %H:%M UTC')}</td></tr>
{'' if external else f'<tr><th>Files read</th><td>{len(files)}</td></tr>'}</table>
{_projects_table(rec)}
{'' if external or not src_lines else f'<table><tr><th>File</th><th>Format</th><th>Components</th><th>Problem</th></tr>{src_lines}</table>'}
</section>

<section id="inv" class="pb"><h2><span class="no">4</span>Component inventory</h2>
<p class="lede">The software is built from {n_comp:,} components. The table below shows how they divide by ecosystem; the full list follows.</p>
<table style="max-width:420px"><tr><th>Ecosystem</th><th>Components</th></tr>{inv_sum}</table>
<table><tr><th>Component</th><th>Version</th><th>Ecosystem</th><th>Licence</th></tr>{shown_inv}</table>{inv_note}</section>

<section id="vul" class="pb"><h2><span class="no">5</span>Vulnerabilities</h2>
<p class="lede">Listed from most to least serious. Severity is the score published with the advisory; known-exploited issues come first within a rating.</p>
{vul_html}</section>

<section id="lic"><h2><span class="no">6</span>Licences</h2>
<p>{_e(cat_sent)} This part is guidance for triage and is not legal advice.</p>
{('<table><tr><th>Component</th><th>Licence</th><th>Status</th><th>Why, and what to do</th></tr>' + lic_rows + '</table>') if lic_rows else '<p>No licence needs a decision.</p>'}</section>

<section id="eol"><h2><span class="no">7</span>End of life</h2>{eol_html}</section>

<section id="lim" style="break-inside:avoid"><h2><span class="no">8</span>Limitations</h2>
<p>The result is only as complete as the bill of materials. A component missing from it, or listed with the wrong version, is
missing from this report too. Advisory data changes daily; a component with no known problem today can have one tomorrow. A
listed vulnerability means the vulnerable version is present. It does not show that the weak code is reachable in the software,
which needs a separate review. Licence results follow the policy applied and the licence text the package declares.</p>
<div class="sig"><div>Prepared by<br>{PRODUCT}</div><div>Reviewed and accepted by<br>{_e(reviewer) or 'Name, role, date'}</div></div></section>

<section id="app" class="pb"><h2><span class="no">A</span>Appendix: all licences</h2>
<table><tr><th>Component</th><th>Version</th><th>Licence</th><th>Status</th></tr>{app_rows}</table></section>

<div class="foot">{PRODUCT} Product designed and developed by <a href="https://ratfleacyber.com">RAT Flea Cyber</a> · <a href="https://{SITE}">{SITE}</a></div>
</div></body></html>"""

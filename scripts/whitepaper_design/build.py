#!/usr/bin/env python3
"""RAT Flea DevSec technical white paper: fixed A4 page layouts, rendered to PDF by render.js.

Copyright (c) 2026 Sudheer Kumar. SPDX-License-Identifier: AGPL-3.0-only.

Output: docs/whitepaper/designed/index.html plus img/ (console screenshots from the public demo console).
    python scripts/whitepaper_design/build.py
    NODE_PATH=<puppeteer> CHROME=<chrome> node scripts/whitepaper_design/render.js   # -> docs/whitepaper/RAT-Flea-DevSec-Whitepaper.pdf
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import diagrams as D  # noqa: E402
from parts import icon, qr_svg  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OUT = os.path.join(ROOT, "docs", "whitepaper", "designed")
DOCS = "https://sudheerkumard.github.io/nervve-devsecops/"
REPO = "https://github.com/sudheerkumard/nervve-devsecops"
VERSION, DATE, PRODUCT = "2.0", "November 2026", "1.10"
ATTR = "RAT Flea DevSec Product designed and developed by Sudheer Kumar"
NAVY, DEEP, TEAL, TEAL_D, BLUE, INK, INK2, LINE, SURF = D.NAVY, D.DEEP, D.TEAL, D.TEAL_D, D.BLUE, D.INK, D.INK2, D.LINE, D.SURF


def logo(fg="#F3FAF8", eye=TEAL, size="12mm"):
    return (f'<svg viewBox="0 0 128 128" style="width:{size};height:{size}" xmlns="http://www.w3.org/2000/svg">'
            f'<path d="M56 77 74 98H95" fill="none" stroke="{fg}" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>'
            f'<path fill="{fg}" fill-rule="evenodd" d="M8 59C23 41 44 29 68 29c22 0 41 10 55 28-15 16-33 28-56 28C44 85 23 76 8 59Z'
            'M35 43c4-2 7-4 11-5 5 12 3 25-5 38-4-1-7-3-10-5 8-11 9-20 4-28Z M51 35c4-1 7-1 11-1 6 14 4 33-5 46-4 0-7-1-10-2 8-14 10-28 4-43Z'
            f'M101 56a16 16 0 1 0-32 0 16 16 0 0 0 32 0Z"/><circle cx="85" cy="56" r="8" fill="{eye}"/></svg>')


CSS = """
@page { size: A4; margin: 0; }
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { background: #5d6878; }
body { font-family: Inter, "DejaVu Sans", sans-serif; color: INK; font-size: 9.3pt; line-height: 1.5;
  -webkit-print-color-adjust: exact; print-color-adjust: exact; font-feature-settings: "ss01", "cv11"; }
.page { width: 210mm; height: 297mm; position: relative; overflow: hidden; background: #fff; margin: 0 auto 8mm; break-after: page; }
@media print { .page { margin: 0; } html, body { background: #fff; } }
.full { position: absolute; inset: 0; }
.inner { position: absolute; left: 17mm; right: 17mm; top: 21mm; bottom: 18mm; }
.dark { background: radial-gradient(110% 80% at 88% 8%, #0f4d63 0%, NAVY 42%, DEEP 100%); color: #fff; }
.dark p, .dark li { color: #c8d8e6; }
h1, h2, h3, h4 { font-family: "Inter Display", Inter, sans-serif; letter-spacing: -0.01em; }
.rh { position: absolute; top: 8.5mm; left: 17mm; right: 17mm; display: flex; justify-content: space-between; align-items: center;
  font-size: 6.9pt; letter-spacing: .14em; text-transform: uppercase; color: INK2; border-bottom: 1px solid LINE; padding-bottom: 2mm; }
.rh .b { display: flex; align-items: center; gap: 2mm; color: NAVY; font-weight: 750; }
.rf { position: absolute; bottom: 7.5mm; left: 17mm; right: 17mm; display: flex; justify-content: space-between; font-size: 6.8pt; color: #8a96a8; }
.dark .rh { color: #9fc3d6; border-color: rgba(255,255,255,.16); } .dark .rh .b { color: #fff; } .dark .rf { color: #8fb0c6; }
.kicker { font-size: 7.4pt; font-weight: 800; letter-spacing: .2em; text-transform: uppercase; color: TEAL_D; margin-bottom: 1.5mm; }
.dark .kicker { color: TEAL; }
.chap { display: flex; align-items: baseline; gap: 3.5mm; margin: 0 0 2.5mm; }
.chap .n { font-family: "Inter Display"; font-weight: 800; font-size: 30pt; color: TEAL_D; line-height: 1; }
.chap h2 { font-size: 21pt; line-height: 1.12; font-weight: 760; color: NAVY; }
.dark .chap h2 { color: #fff; } .dark .chap .n { color: TEAL; }
.lede { font-size: 10.6pt; line-height: 1.5; color: INK2; margin-bottom: 4mm; }
.dark .lede { color: #c8d8e6; }
h3 { font-size: 11.6pt; color: NAVY; font-weight: 740; margin: 3.4mm 0 1.6mm; }
.dark h3 { color: #fff; }
p { margin: 0 0 2.2mm; color: #253247; } ul { margin: 0 0 2.4mm 4.6mm; } li { margin: 0 0 1mm; color: #253247; }
.small, .small p, .small li { font-size: 8.3pt; line-height: 1.45; }
.cols { display: grid; gap: 5.5mm; } .c2 { grid-template-columns: 1fr 1fr; } .c3 { grid-template-columns: repeat(3, 1fr); }
.c4 { grid-template-columns: repeat(4, 1fr); } .c32 { grid-template-columns: 1.35fr 1fr; }
.card { background: SURF; border: 1px solid LINE; border-radius: 2.6mm; padding: 3.6mm 4mm; }
.card h4 { font-size: 10pt; color: NAVY; margin-bottom: 1mm; font-weight: 720; }
.card p, .card li { font-size: 8.3pt; line-height: 1.43; margin-bottom: 0; color: INK2; }
.card.t { background: #ecf9f5; border-color: #a8e3d3; } .card.t h4 { color: TEAL_D; }
.dark .card { background: rgba(255,255,255,.06); border-color: rgba(255,255,255,.14); } .dark .card h4 { color: #fff; } .dark .card p { color: #b8cadb; }
.ico { width: 8.4mm; height: 8.4mm; border-radius: 2.2mm; background: #e2f6f0; display: grid; place-items: center; margin-bottom: 2mm; }
.ico svg { width: 5mm; height: 5mm; } .dark .ico { background: rgba(89,227,194,.14); }
.band { background: linear-gradient(135deg, NAVY, DEEP); color: #fff; border-radius: 3mm; padding: 5mm 6mm; display: grid; gap: 5mm; }
.stat b { display: block; font-family: "Inter Display"; font-weight: 800; font-size: 22pt; line-height: 1; color: #fff; }
.stat span { display: block; font-size: 7.8pt; line-height: 1.38; color: #b9d2e2; margin-top: 1.6mm; }
.stat i { font-style: normal; color: TEAL; font-size: 6.6pt; }
table { width: 100%; border-collapse: collapse; font-size: 8.1pt; line-height: 1.4; margin: 1mm 0 3mm; }
th { text-align: left; font-size: 7pt; letter-spacing: .08em; text-transform: uppercase; color: INK2; font-weight: 750;
  border-bottom: 1.4px solid NAVY; padding: 1.6mm 2mm; }
td { border-bottom: 1px solid LINE; padding: 1.5mm 2mm; vertical-align: top; color: #253247; }
td b { color: NAVY; } tr:nth-child(even) td { background: #fafcfd; }
.mono { font-family: "DejaVu Sans Mono", monospace; font-size: 7.6pt; }
.code { background: DEEP; color: #d6e6f2; border-radius: 2.6mm; padding: 3.6mm 4mm; font-family: "DejaVu Sans Mono", monospace;
  font-size: 7.4pt; line-height: 1.55; white-space: pre; }
.code .k { color: #8fd8c6; } .code .c { color: #7f93ad; } .code .r { color: #ffa37a; }
.fig { border: 1px solid LINE; border-radius: 2.6mm; padding: 3mm; background: #fff; margin: 1mm 0 2mm; }
.cap { font-size: 7.6pt; color: INK2; margin: 1mm 0 3mm; } .cap b { color: NAVY; }
.shot { width: 100%; border-radius: 2mm; border: 1px solid LINE; display: block; box-shadow: 0 2mm 6mm rgba(11,42,74,.12); }
.callout { border-left: 1.2mm solid TEAL; background: #f1fbf8; padding: 3mm 4mm; border-radius: 0 2.4mm 2.4mm 0; margin: 2mm 0 3mm; }
.callout p { margin: 0; color: #1d3b44; font-size: 9pt; }
.tag { display: inline-block; font-size: 6.8pt; font-weight: 700; letter-spacing: .06em; padding: .5mm 1.8mm; border-radius: 1.4mm;
  background: #e2f6f0; color: TEAL_D; margin-right: 1mm; }
.toc { display: grid; grid-template-columns: 1fr 1fr; gap: 0 8mm; }
.toc div { display: flex; justify-content: space-between; border-bottom: 1px solid LINE; padding: 1.7mm 0; font-size: 8.8pt; }
.toc span:first-child b { color: TEAL_D; display: inline-block; width: 7mm; }
.toc span:last-child { color: INK2; }
.pr { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3mm; }
.pr div { border-radius: 2.4mm; padding: 3mm; color: #fff; } .pr b { display: block; font-size: 15pt; font-family: "Inter Display"; }
.pr span { font-size: 7.8pt; }
"""
for k, v in {"INK2": INK2, "INK": INK, "NAVY": NAVY, "DEEP": DEEP, "TEAL_D": TEAL_D, "TEAL": TEAL, "LINE": LINE, "SURF": SURF}.items():
    CSS = CSS.replace(k, v)

PAGES = []


def page(body, section="", dark=False, chrome=True):
    PAGES.append((body, section, dark, chrome))


def chap(n, title, lede=None):
    return (f'<div class="chap"><span class="n">{n}</span><h2>{title}</h2></div>' + (f'<p class="lede">{lede}</p>' if lede else ""))


def card(ic, title, text, cls=""):
    return f'<div class="card {cls}">{f"""<div class="ico">{icon(ic, TEAL_D)}</div>""" if ic else ""}<h4>{title}</h4><p>{text}</p></div>'


def table(head, rows, widths=None):
    cg = "".join(f'<col style="width:{w}">' for w in widths) if widths else ""
    return ("<table>" + (f"<colgroup>{cg}</colgroup>" if cg else "") + "<tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>")


def fig(svg, caption):
    return f'<div class="fig">{svg}</div><p class="cap">{caption}</p>'


def shot(name, caption, h=None):
    st = f' style="height:{h};object-fit:cover;object-position:top left"' if h else ""
    return f'<img class="shot" src="img/console-{name}.jpg" alt=""{st}><p class="cap">{caption}</p>'


# ============================================================================ pages
def cover():
    art = "".join(f'<circle cx="{x}" cy="{y}" r="{r}" fill="none" stroke="rgba(89,227,194,{o})" stroke-width="1"/>'
                  for x, y, r, o in [(160, 120, 90, .25), (160, 120, 150, .16), (160, 120, 220, .1), (160, 120, 300, .06)])
    page(f"""
<svg viewBox="0 0 320 320" style="position:absolute;right:-30mm;top:-20mm;width:170mm;height:170mm">{art}</svg>
<div style="position:absolute;right:28mm;top:42mm;width:78mm;height:78mm;border-radius:50%;display:grid;place-items:center;
  background:radial-gradient(circle at 50% 42%,rgba(89,227,194,.22),transparent 66%);box-shadow:inset 0 0 0 1px rgba(89,227,194,.3),0 0 30mm rgba(89,227,194,.18)">
  {logo(size="52mm")}</div>
<div style="position:absolute;left:18mm;top:16mm;display:flex;align-items:center;gap:3mm">{logo(size="11mm")}
  <div><div style="font:800 13pt 'Inter Display';color:#fff;letter-spacing:-.01em">RAT Flea DevSec</div>
  <div style="font-size:6.8pt;letter-spacing:.24em;color:#7fd8cc">RAT FLEA CYBER</div></div></div>
<div style="position:absolute;left:18mm;right:18mm;top:150mm">
  <div class="kicker">Technical white paper · version {VERSION} · {DATE}</div>
  <h1 style="font-size:36pt;line-height:1.04;font-weight:800;color:#fff;margin:3mm 0 5mm">Find it. Prove it.<br>Stop it before release.</h1>
  <p style="font-size:12pt;line-height:1.5;color:#c8d8e6;max-width:150mm">The architecture, engines and controls of a unified DevSecOps
  platform that secures software from the first commit to the running workload, with one finding model, one risk score,
  one policy and verifiable evidence.</p>
  <div style="display:flex;gap:2.5mm;margin-top:7mm;flex-wrap:wrap">{"".join(f'<span style="border:1px solid rgba(89,227,194,.45);color:#bfeee2;border-radius:10mm;padding:1.2mm 3.4mm;font-size:7.8pt">{t}</span>' for t in
  ["Code", "Dependencies", "Secrets", "Pipelines", "Cloud", "Kubernetes", "Runtime", "AI"])}</div>
</div>
<div style="position:absolute;left:18mm;right:18mm;bottom:12mm;display:flex;justify-content:space-between;font-size:7.4pt;color:#8fb0c6;
  border-top:1px solid rgba(255,255,255,.14);padding-top:3mm"><span>{ATTR}</span><span>{REPO.replace("https://", "")}</span></div>
""", dark=True, chrome=False)


def control_and_contents():
    toc = [("01", "Executive summary"), ("02", "The challenge"), ("03", "Platform overview"), ("04", "Technical architecture"),
           ("05", "Scan engine and analysis pipeline"), ("06", "Vulnerability and licence intelligence"),
           ("07", "Verification, prioritisation and reachability"), ("08", "Learning from triage"),
           ("09", "Software supply-chain defence"), ("10", "Policy, release gate and integrity"),
           ("11", "Cloud, Kubernetes, identities and runtime"), ("12", "AI application security and AI assistance"),
           ("13", "Console, reporting and evidence"), ("14", "Integrations"), ("15", "Security of the platform"),
           ("16", "Deployment architecture"), ("17", "Compliance alignment"), ("18", "Implementation roadmap"),
           ("19", "Accuracy, limits and transparency"), ("20", "Licensing, author and references")]
    page(f"""
<div class="kicker">Document control</div>
{table(["Item", "Value"], [
        ["Title", "RAT Flea DevSec — Technical White Paper"],
        ["Version", f"{VERSION} ({DATE}) · describes product release {PRODUCT}"],
        ["Classification", "Public. May be shared with customers, partners and auditors"],
        ["Audience", "CISOs, security architects, AppSec and platform engineering leads, DevOps, GRC and procurement reviewers"],
        ["Supersedes", "White paper 1.4 (leadership edition)"],
        ["Owner", "Sudheer Kumar, product author"],
        ["Documentation", f'<a href="{DOCS}">{DOCS}</a>']], ["32mm", "auto"])}
<h3>What changed in version {VERSION}</h3>
<ul class="small">
<li><b>New brand and identity:</b> RAT Flea DevSec, with a new mark, console, sign-in experience and reports.</li>
<li><b>Technical depth:</b> full logical, scan-pipeline, intelligence and deployment architecture with component responsibilities.</li>
<li><b>New in release 1.10:</b> built-in verification of every finding, function-level reachability, triage memory, malicious-package
detection before an advisory exists, an offline licence database, combined SBOM reports and executive and compliance reports.</li>
</ul>
<div class="kicker" style="margin-top:6mm">Contents</div>
<div class="toc">{"".join(f'<div><span><b>{n}</b>{t}</span><span></span></div>' for n, t in toc)}</div>
<div class="callout" style="margin-top:6mm"><p><b>About this paper.</b> Every capability described here ships in the product today and is documented at
{DOCS}. Figures from third-party research are quoted as published by their authors and are referenced in section 20.</p></div>
""", "Document control")


def executive():
    page(f"""
{chap("01", "Executive summary")}
<p class="lede">Software is now attacked through every stage of its delivery. Exploiting a vulnerability became the most common way
into an organisation in 2026, almost half of breaches involve a third party, and regulators now expect an exploited vulnerability
to be reported within 24 hours. Separate tools for each stage produce separate numbers, and none of them can answer the board's
question: <i>are we safer, and can we prove it?</i></p>
<div class="band c4" style="margin:2mm 0 5mm">
 <div class="stat"><b>31%</b><span>of breaches start with an exploited vulnerability <i>[1]</i></span></div>
 <div class="stat"><b>48%</b><span>of breaches involve a third party <i>[1]</i></span></div>
 <div class="stat"><b>$4.99M</b><span>average cost of a data breach <i>[2]</i></span></div>
 <div class="stat"><b>24 h</b><span>EU CRA early warning for exploited vulnerabilities <i>[3]</i></span></div>
</div>
<p><b>RAT Flea DevSec</b> is a unified DevSecOps and cloud-native application protection platform. Fifteen engines and
<b>347 built-in rules</b> cover code, dependencies, secrets, infrastructure as code, CI and CD pipelines, the software supply chain,
AI applications, running APIs, cloud accounts, Kubernetes, identities and runtime. Every result becomes one finding record with one
exploitability-based risk score, governed by one policy that is enforced from the developer's editor to Kubernetes admission.</p>
<div class="cols c3" style="margin-top:3mm">
{card("shield", "Fewer, truer alerts", "Each finding carries a confidence and the checks behind it. Reachability shows whether the vulnerable function is called, and triage memory reuses your team's decisions.")}
{card("stop", "Unsafe code does not ship", "A commit-bound release gate fails closed on unscanned code, missing engines or new policy violations, from CI to the Argo CD sync.")}
{card("doc", "Evidence on demand", "Framework-mapped reports, SBOM, VEX, CBOM, EU CRA clocks and a hash-chained audit trail, computed from stored scans.")}
{card("package", "Supply-chain attacks caught early", "Malicious, look-alike and hallucinated packages, and releases that behave like malware, reported before an advisory exists.")}
{card("cloud", "Code to cloud to runtime", "Cloud, Kubernetes, identity and runtime findings are linked to the repository and file that created them, as attack paths.")}
{card("server", "Runs where you need it", "SaaS, dedicated, on-premises or fully air-gapped, with offline vulnerability, licence and end-of-life intelligence built in.")}
</div>
<div class="callout" style="margin-top:4mm"><p><b>Bottom line.</b> One platform replaces a chain of point tools with a single, verifiable answer: what is
exposed, what to fix first, whether the release is safe, and the evidence to prove it to an auditor or a regulator.</p></div>
""", "Executive summary")


def challenge():
    rows = [["Code", "Injection, unsafe deserialisation, weak cryptography", "Exploit the application directly"],
            ["Dependencies", "Known-vulnerable packages, deep transitive chains", "Exploit a published CVE before it is patched"],
            ["Package registries", "Malicious, typosquatted or hijacked releases; names invented by AI assistants", "Run code on every laptop and CI runner that installs it"],
            ["Secrets", "Keys and tokens in source or pipeline files", "Log in as the service"],
            ["Infrastructure as code", "Privileged containers, public storage, open security groups", "Escape to the host or the cloud account"],
            ["CI pipelines", "Script injection, unpinned actions, over-privileged tokens", "Poison the build and ship a backdoor"],
            ["CD and GitOps", "Auto-sync of moving branches, deploys without approval", "Push straight to production"],
            ["Running APIs", "Broken object- and function-level authorisation", "Read or change other customers' data"],
            ["AI components and agents", "Prompt injection, unpinned models, agents with shell tools, poisoned agent rules", "Execute code or exfiltrate data through the model"],
            ["Cloud and identities", "Public data stores, open management ports, over-privileged identities", "Read the data or take over the account"],
            ["Running workloads", "Shells and miners in production, credential theft from metadata services", "Move from one pod to the cloud account"]]
    page(f"""
{chap("02", "The challenge", "The delivery chain itself has become the attack surface. Each stage fails in its own way, and attackers use whichever is weakest.")}
{table(["Stage", "Typical failure", "What attackers do"], rows, ["30mm", "auto", "52mm"])}
<h3>Why point tools fall short</h3>
<div class="cols c3">
{card("layers", "Fragmented signal", "Each tool brings its own severity scale, dashboard and exceptions list. The same weakness appears three times, and nobody can say which of the thousands of alerts matters.")}
{card("clock", "Advisories arrive late", "Malicious releases do their damage in the hours before an advisory exists. Tools that only match advisories see them after the fact.")}
{card("eye", "No proof", "Reports are assembled by hand before each audit. Leadership cannot see the trend, and auditors cannot trace a figure back to evidence.")}
</div>
""", "The challenge")


def overview():
    eng = [("code", "SAST", "55 rules · taint analysis with bundled analysers · 10+ languages"),
           ("key", "Secrets", "59 provider-specific rules · optional live validity check"),
           ("package", "SCA & SBOM", "OSV, GitHub, NVD · KEV · EPSS · function-level reachability"),
           ("doc", "Licences", "SPDX expression policy · offline database of 47,047 packages"),
           ("clock", "End-of-life", "490 runtimes, frameworks and operating systems"),
           ("layers", "Infrastructure as code", "29 structural rules plus bundled IaC analyser"),
           ("pipeline", "CI pipeline posture", "21 rules mapped to OWASP Top 10 CI/CD"),
           ("rocket", "CD / GitOps posture", "14 rules: Argo CD, Flux, Helm, Tekton, cloud builds"),
           ("chain", "Supply-chain defence", "13 rules incl. pre-advisory malware detection"),
           ("brain", "AI & agent security", "22 rules · OWASP LLM and Agentic Top 10"),
           ("globe", "Live app & API testing", "27 checks · multi-user authorisation testing"),
           ("cloud", "Cloud posture (CSPM)", "67 checks · Azure, AWS, Google Cloud"),
           ("wheel", "Kubernetes (KSPM)", "25 checks · Pod Security, RBAC, exposure"),
           ("user", "Identities (CIEM)", "14 checks · effective privilege, MFA, keys"),
           ("pulse", "Runtime (CWPP)", "Falco and Tetragon · MITRE ATT&CK"),
           ("path", "Attack paths", "exposure + weakness + privilege on one workload")]
    page(f"""
{chap("03", "Platform overview", "Fifteen engines, one finding schema and one policy. Results from any engine, and from other scanners you already run, become the same record.")}
<div class="band c4" style="margin-bottom:5mm">
 <div class="stat"><b>347</b><span>built-in detection rules across 12 rule sets</span></div>
 <div class="stat"><b>15</b><span>engines from code to cloud to runtime</span></div>
 <div class="stat"><b>500+</b><span>automated tests on every change, including a labelled benchmark</span></div>
 <div class="stat"><b>0</b><span>outbound connections needed in air-gapped mode</span></div>
</div>
<div class="cols c4" style="gap:3mm">{"".join(card(i, t, s) for i, t, s in eng)}</div>
<h3>One finding record</h3>
<p class="small">Every result carries severity, the RAT Flea Risk Score (0–100), priority P0–P3 with an SLA, a CISA SSVC decision, verification
confidence, reachability, CWE and CVE identifiers, framework references, and the exact location: a link to the file and line at the
scanned commit, or the package and version. Container images, cryptography (CBOM) and repository practice (19 checks mapped to the
OpenSSF OSPS Baseline) are covered as well.</p>
""", "Platform overview")


def architecture():
    page(f"""
{chap("04", "Technical architecture", "A stateless API and console, a scan engine that runs where the code is, an intelligence layer that works online or offline, and a durable worker, on tenant-isolated storage.")}
{fig(D.architecture(), "<b>Figure 1 — Logical architecture.</b> Clients reach the platform through a TLS edge and single sign-on. The scan engine runs in CI or in the platform; storage and secrets sit on a separate data network.")}
<div class="cols c4" style="gap:3mm">
{card("", "1 · Scan", "The CLI scans in the pipeline, or the worker scans a connected repository read-only; code never needs to leave the runner.")}
{card("", "2 · Ingest", "Findings and the SBOM are uploaded over TLS with a tenant-bound key, verified, de-duplicated and evaluated against the policy.")}
{card("", "3 · Act", "The gate answers the pipeline; tickets, chat alerts and AutoFix pull requests go to the owning team.")}
{card("", "4 · Prove", "Dashboards, reports and exports are computed from stored scans, and every change is written to the audit chain.")}
</div>
""", "Technical architecture")
    rows = [["<b>API & console</b>", "Python, FastAPI; single self-contained console page", "Ingest, findings, policy evaluation, release gate, reports, exports, AI features, triage memory, ticket routing, audit", "Stateless; scale horizontally behind the edge; bounded scan queue (<span class='mono'>MYELIN_SCAN_CONCURRENCY</span>)"],
            ["<b>Scan engine</b>", "Python package and CLI (<span class='mono'>myelin</span>), container image", "Discovery, dependency resolution, 15 engines, advisory matching, reachability, scoring, verification, de-duplication", "Runs in the CI runner, the platform worker or an air-gapped host; same results everywhere"],
            ["<b>Bundled analysers</b>", "Opengrep with the RAT Flea taint rule pack, Trivy, Grype, Gitleaks, Checkov, Bandit; optional OWASP ZAP", "Deep analysis run in parallel with the built-in engines; output normalised and de-duplicated", "Versions pinned in the image; checked for updates every week"],
            ["<b>Worker</b>", "Same image, worker mode", "Advisory synchronisation, SBOM re-matching, scheduled scans, cloud and Kubernetes collectors, automatic model review", "Durable jobs with tenant allowlists, leases and attempt limits"],
            ["<b>PostgreSQL 16</b>", "Alembic migrations", "Findings, scans, policies, exceptions, memories, inventories, audit log", "Forced row-level security; the application role cannot bypass it"],
            ["<b>OpenBao / Vault</b>", "Secret references (<span class='mono'>vault://</span>, <span class='mono'>env://</span>)", "Source, ITSM, cloud, test-identity and model credentials", "Never stored in the database, logs or reports"],
            ["<b>Identity</b>", "Keycloak 26 or Microsoft Entra ID / Okta", "OIDC sign-in, MFA and step-up, role mapping", "Backend-for-frontend sessions with CSRF protection"],
            ["<b>Edge</b>", "Caddy 2", "TLS termination for the console, API and identity provider", "Only component with a published port"]]
    page(f"""
<div class="kicker">04 · Technical architecture</div>
<h3 style="margin-top:0">Components and responsibilities</h3>
{table(["Component", "Technology", "Responsibility", "Scaling and isolation"], rows, ["27mm", "40mm", "auto", "44mm"])}
<h3>Design principles</h3>
<div class="cols c2">
{card("server", "Stateless and portable", "The same container images run as multi-tenant SaaS, a dedicated tenant, on Docker Compose or Helm, or fully air-gapped. Nothing depends on a hosted service.")}
{card("lock", "Isolation by default", "Tenant isolation is enforced by the database, not only the application. Credentials are held by reference in a vault, and storage is unreachable from the edge network.")}
{card("eye", "Source code is not retained", "Repositories are fetched read-only for the duration of a scan. In CI, code never leaves the runner: only findings and the SBOM are uploaded.")}
{card("check", "Deterministic first, AI optional", "Every verdict, score and gate decision is reproducible from rules and data. Models add explanations and reviews beside them, never instead of them.")}
</div>
""", "Technical architecture")


def engine_pipeline():
    page(f"""
{chap("05", "Scan engine and analysis pipeline", "One command scans a repository, a container image or an SBOM. The orchestrator runs every engine in ten deterministic steps and produces one result set.")}
{fig(D.scan_pipeline(), "<b>Figure 2 — Analysis pipeline.</b> The same steps run in CI, in the platform and on an air-gapped host.")}
<div class="cols c32">
<div>
<h3 style="margin-top:0">What each step does</h3>
<ul class="small">
<li><b>Discover and resolve.</b> Languages, manifests and lockfiles for npm, PyPI, Maven, Gradle, Go, Cargo, NuGet, Composer, RubyGems and
more; SPDX and CycloneDX SBOMs; container layers. The dependency tree records which direct dependency introduced each transitive one.</li>
<li><b>Analyse.</b> Built-in engines and bundled analysers run in parallel. A required analyser that fails is reported, so a scan is never
silently incomplete.</li>
<li><b>Match.</b> Components are matched against advisories (online, or from the offline pack), CISA KEV, EPSS, licence policy and
end-of-life data.</li>
<li><b>Reach, score and verify.</b> Reachability, the RAT Flea Risk Score, the SSVC decision and a confidence verdict are added to every
finding (section 7).</li>
<li><b>De-duplicate and remember.</b> Results describing the same problem are merged; approved triage memories are applied (section 8).</li>
<li><b>Decide.</b> The policy returns pass, warn or block; SARIF, JSON, SBOM and CBOM are written for the pipeline and the platform.</li>
</ul></div>
<div>
<h3 style="margin-top:0">Running a scan</h3>
<div class="code"><span class="c"># any CI system, or a laptop</span>
myelin scan . \\
  --policy policy.yaml \\
  --upload $RATFLEA_URL \\
  --sarif results.sarif

<span class="c"># optional model review of the
# 25 most uncertain findings</span>
myelin scan . --ai-verify 25

<span class="c"># deployment: the exact commit</span>
myelin gate --repo payments-api \\
  --commit $SHA --scope new \\
  --require sast,sca,secrets</div>
<p class="cap">Ready-made templates exist for GitHub Actions, Azure Pipelines, GitLab CI, Jenkins, Bitbucket Pipelines, AWS CodeBuild,
Google Cloud Build and an Argo CD PreSync hook.</p>
</div></div>
""", "Scan engine")


def intelligence():
    page(f"""
{chap("06", "Vulnerability and licence intelligence", "Detection is only as current as its data. RAT Flea DevSec combines live feeds with offline packs, so connected and air-gapped sites get the same answers.")}
{fig(D.intelligence(), "<b>Figure 3 — Intelligence flow.</b> Sources are collected online, packaged with checksums, and shipped in the image for offline use.")}
<h3 style="margin-top:0">Data sets</h3>
{table(["Data set", "Contents", "Used for"], [
        ["<b>Advisories</b>", "OSV, GitHub reviewed advisories, NVD CVE 2.0; fixed versions; vulnerable-function symbols", "SCA, containers, SBOM re-match, reachability"],
        ["<b>Exploitation</b>", "CISA Known Exploited Vulnerabilities, FIRST EPSS", "Risk score, SSVC, release gate, EU CRA clocks"],
        ["<b>Licences</b>", "47,047 packages across major ecosystems, SPDX-normalised", "Licence policy when manifests omit licences"],
        ["<b>End-of-life</b>", "490 products and their release cycles", "Unsupported runtimes, frameworks, operating systems"],
        ["<b>Malicious indicators</b>", "OSV MAL- advisories and a curated indicator pack", "Known malicious releases (NM-SUP-001)"]], ["32mm", "auto", "60mm"])}
<div class="cols c2">
<div>
<h3 style="margin-top:0">Freshness</h3>
<ul class="small">
<li><b>Online scans</b> query advisories and registries live, with caching, and fall back to the offline data if a source is unreachable.</li>
<li><b>Stored SBOMs are re-matched</b> when new advisories arrive, so a vulnerability published after the scan still raises a finding.</li>
<li><b>Weekly engine refresh.</b> Bundled analyser versions, new reviewed advisories, KEV additions, and licence and end-of-life deltas are
collected every week; rule and data updates are reviewed before release.</li>
<li><b>Air-gapped sites</b> carry the offline pack in with the image or with <span class="mono">myelin advisories download</span>.</li>
</ul></div>
<div>
<div class="callout" style="margin-top:0"><p><b>Licence normalisation.</b> Names, URLs and licence texts are mapped to SPDX identifiers and evaluated as
SPDX expressions (<span class="mono">AND</span>, <span class="mono">OR</span>, <span class="mono">WITH</span>), with unresolved alternatives sent to review.</p></div>
<div class="callout"><p><b>Verifiable data.</b> Each data file ships with a SHA-256 checksum, so the data a scan used can be traced to its build.</p></div>
</div></div>
""", "Intelligence")


def verification():
    page(f"""
{chap("07", "Verification, prioritisation and reachability", "Severity alone does not say what to fix first. Every finding is verified, scored for exploitability and checked for reachability before anyone triages it.")}
<h3 style="margin-top:0">Verification: a confidence for every finding</h3>
<p class="small">Each engine starts from its own baseline confidence, and each check that applies raises or lowers it. The finding shows the
checks, so a reviewer can see why. <b>Confirmed</b> is reserved for proof: a provider accepted a leaked credential, an attack was reproduced
against the running application, a malicious-package advisory names the exact version, or the vulnerable function is called.</p>
{fig(D.verdict_ladder(), "<b>Figure 4 — Verification verdicts.</b> Computed offline on every scan; nothing changes a finding's status without a person.")}
<div class="cols c2">
<div>
<h3 style="margin-top:0">The RAT Flea Risk Score</h3>
<p class="small">A 0–100 score combining base severity (CVSS), the probability of exploitation in the next 30 days (EPSS), known exploitation
(CISA KEV), reachability from first-party code, internet exposure and asset criticality. The score sets the priority and the SLA:</p>
<div class="pr">
<div style="background:#b42318"><b>P0</b><span>fix within 2 days</span></div><div style="background:#c2410c"><b>P1</b><span>within 7 days</span></div>
<div style="background:#2b5cf0"><b>P2</b><span>within 30 days</span></div><div style="background:#64748b"><b>P3</b><span>within 90 days</span></div></div>
<p class="small" style="margin-top:3mm"><b>CISA SSVC.</b> Every finding is placed on the CISA decision tree (Track, Track*, Attend, Act) from
exploitation, automatability, technical impact and mission impact, and the decision points are shown with it.</p>
</div>
<div>
<h3 style="margin-top:0">Function-level reachability</h3>
{table(["Level", "Meaning"], [
        ["<b>Function called</b>", "A call to a vulnerable function was found; file, line and code are shown"],
        ["<b>Imported, not called</b>", "The advisory publishes its vulnerable functions and none is called; priority drops"],
        ["<b>Imported</b>", "Package imported; no function-level data in the advisory"],
        ["<b>Not imported</b>", "No first-party file imports the package"],
        ["<b>Transitive</b>", "Reachable only through the package that pulls it in"]], ["34mm", "auto"])}
<p class="small">Symbols come from structured advisory data (such as Go and RustSec function lists) and from names in the advisory text;
text names only confirm a call, never rule one out.</p>
</div></div>
<h3>Optional model review</h3>
<p class="small">For findings that remain uncertain, a model can read the surrounding code and record a verdict, confidence, reasoning and an exploit
scenario beside the built-in verdict: from the CLI (<span class="mono">--ai-verify</span>), the console, or automatically after each scan.
Supported providers are Anthropic, OpenAI, Azure OpenAI and any OpenAI-compatible server inside your network, so reviews can run air-gapped.
Secret values are never sent and tokens are redacted from every code window.</p>
<div class="cols c2" style="margin-top:2mm">
<div class="card"><h4>Worked example (demo data)</h4><p>An API served over plain HTTP: impact from CVSS 7.5 <b>+38.0</b>, internet exposure
<b>+10.0</b>, reachable code path <b>+10.0</b>, business criticality weighting → <b>58.5 / 100, priority P2</b>. Verification: <b>Likely real, 85%</b>
— observed in the running application's responses. SSVC: <b>Track</b>.</p></div>
<div class="card t"><h4>Why it matters</h4><p>Teams start with the findings that are both proven or likely real and exploitable, instead of the
longest list. Findings that are unreachable or in test code stay visible, with the reason, but stop competing for attention.</p></div>
</div>
""", "Verification and prioritisation")


def triage_memory():
    page(f"""
{chap("08", "Learning from triage", "When your team makes the same decision twice, the platform remembers it, so the next scan does not ask the same question again.")}
<div class="cols c2">
<div>
<p>When the same kind of finding is marked as a false positive more than once, RAT Flea DevSec <b>suggests a triage memory</b>: the rule, the
narrowest scope that covers those decisions (repository, path prefix, package), and the reason the team gave. A memory can also be
created from a single finding.</p>
{table(["State", "Effect"], [
        ["<b>Suggested</b>", "Nothing changes until a policy owner approves it"],
        ["<b>Active · auto</b>", "Matching open and new findings are marked as false positives with the memory as the reason: reversible and audited"],
        ["<b>Active · advice</b>", "The memory is shown on matching findings; nothing is changed"],
        ["<b>Disabled</b>", "Kept for the record, no longer applied"]], ["30mm", "auto"])}
</div>
<div>
<div class="card t"><h4>Safety rules</h4><ul>
<li>Findings that are <b>proven</b>, listed in <b>CISA KEV</b>, <b>critical</b>, or a <b>live credential</b> are never triaged automatically; they receive the memory's advice only.</li>
<li>A memory never grows beyond the evidence that produced it: its scope is the narrowest one covering the decisions.</li>
<li>Memories apply <b>before the pipeline gate</b>, so a decision already made does not block the next build.</li>
<li>Every suggestion, approval, application and deletion is written to the audit trail; the console shows how many open findings each memory would change before it is approved.</li>
</ul></div>
<h3>Where it pays off</h3>
<p class="small">Fixture and generated code, vendored samples, deliberate test credentials and accepted framework patterns are typical
sources of repeated decisions. Capturing them once removes recurring noise for every repository they apply to.</p>
</div></div>
<h3>De-duplication and governed suppression</h3>
<div class="cols c3">
{card("layers", "One finding per issue", "Results from different engines and imported scanners describing the same problem are merged, keeping every source as evidence.")}
{card("flag", "Reasons are required", "Every suppression needs a recorded reason. Accepted risks are time-boxed and stop applying automatically when they expire.")}
{card("team", "Four-eyes exceptions", "Exceptions are exactly scoped and need independent approval with MFA; the requester cannot approve their own.")}
</div>
""", "Learning from triage")


def supply_chain():
    page(f"""
{chap("09", "Software supply-chain defence", "The largest recent supply-chain incidents did not come through known CVEs. RAT Flea DevSec looks at the release itself, not only at the advisory that describes it later.")}
<h3 style="margin-top:0">Before an advisory exists</h3>
{fig(D.axios_timeline(), "<b>Figure 5 — Pre-advisory detection, modelled on the March 2026 compromise of a popular HTTP client package.</b> Release age, package age and install-time behaviour need no advisory.")}
{table(["Rule", "What it reports"], [
        ["<b>NM-SUP-011</b>", "The resolved version was published hours ago (default window 72 hours), when most malicious releases are still live"],
        ["<b>NM-SUP-012</b>", "Install-time behaviour typical of malware, scored 0–10: network calls, download-and-execute, obfuscated payloads, reading every environment variable or credential files, self-deletion, per-platform payloads, paste or webhook hosts, persistence. Read from installed copies (offline) and from published archives (online), in memory and never executed"],
        ["<b>NM-SUP-013</b>", "A brand-new package (created within 30 days) that runs install scripts, often pulled in transitively: the pre-staged dropper pattern"]], ["24mm", "auto"])}
<h3>Known threats and weak practices</h3>
{table(["Question", "How it is answered"], [
        ["Is this exact version a known malicious release?", "Bundled indicator pack (offline) and OSV malicious-package advisories (online); treated as an incident with rotation guidance"],
        ["Is it a look-alike of a popular package?", "One-edit and separator variants of popular npm and PyPI names; known independent packages excluded"],
        ["Does the dependency exist at all?", "Direct dependencies checked against the public registry: a missing name may be an AI-hallucinated package an attacker can register"],
        ["Can the public index win over the private one?", "Dependency confusion (<span class='mono'>--extra-index-url</span>) in requirements, pip configuration, Dockerfiles and CI"],
        ["Will a just-published release be installed?", "Missing lockfiles and missing dependency cooldown (npm, pnpm and Yarn minimum release age)"],
        ["Can an install steal CI secrets?", "Install scripts in jobs that hold tokens, secret dumps, inherited secrets, cache and artifact poisoning, OIDC on untrusted triggers"],
        ["Is the repository already compromised?", "Worm and exfiltration indicators: known workflow names, endpoints, discussion-triggered backdoors"]], ["52mm", "auto"])}
""", "Supply-chain defence")


def policy_gate():
    pol = ('<span class="k">name</span>: production\n<span class="k">mode</span>: enforce          <span class="c"># audit | warn | enforce</span>\n'
           '<span class="k">gates</span>:\n  - <span class="k">id</span>: block-known-exploited\n    <span class="k">when</span>: {{ kev: true }}\n'
           '    <span class="k">action</span>: <span class="r">block</span>\n  - <span class="k">id</span>: block-critical-reachable\n'
           '    <span class="k">when</span>: {{ severity: [critical], reachable: true }}\n    <span class="k">action</span>: <span class="r">block</span>\n'
           '  - <span class="k">id</span>: block-live-secrets\n    <span class="k">when</span>: {{ engine: [secrets], severity: [critical, high] }}\n'
           '    <span class="k">action</span>: <span class="r">block</span>\n  - <span class="k">id</span>: block-p0\n'
           '    <span class="k">when</span>: {{ mrs_gte: 80 }}       <span class="c"># RAT Flea Risk Score</span>\n    <span class="k">action</span>: <span class="r">block</span>').replace("{{", "{").replace("}}", "}")
    page(f"""
{chap("10", "Policy, release gate and integrity", "One versioned policy decides what warns and what blocks at every stage: pull request, pipeline, deployment and admission.")}
{fig(D.gate_flow(), "<b>Figure 6 — Release control.</b> The deployment gate asks about the exact commit being deployed and fails closed.")}
<div class="cols c2">
<div><div class="code">{pol}</div><p class="cap">A policy is YAML or OPA/Rego, versioned and identified by a content digest.</p></div>
<div>
<ul class="small">
<li><b>Fails closed.</b> An unscanned commit is blocked; <span class="mono">--require</span> blocks when a required engine did not run, so a
green gate always means complete coverage.</li>
<li><b>Only what is new.</b> <span class="mono">--scope new</span> lets only findings introduced by the commit block, so existing debt does not
stall unrelated releases.</li>
<li><b>Governed change.</b> Policies are immutable versions published after four-eyes approval, bound at organisation, project or repository
level with deterministic inheritance, and run in audit, warn or enforce mode.</li>
<li><b>Artifact integrity.</b> Signing and provenance bind the gate decision to the built artifact; the bundled Kyverno policy
verifies them at admission, and its reports are ingested next to build and scan evidence.</li>
</ul></div></div>
<h3>The closed loop</h3>
<div class="cols c4">
{card("ticket", "Assign", "One ticket per finding in Jira, ServiceNow or Azure Boards, routed to the owning team; alerts to Teams and Slack.")}
{card("bolt", "Fix", "Upgrade plans and AutoFix pull requests on GitHub, GitLab and Azure DevOps for mechanical fixes.")}
{card("check", "Verify", "The next scan by the same engines closes what is gone and reopens regressions; tickets resolve themselves.")}
{card("doc", "Prove", "Remediation campaigns with four-eyes approval, and VEX statements reviewed by an analyst.")}
</div>
""", "Policy and gate")


def cloud():
    page(f"""
{chap("11", "Cloud, Kubernetes, identities and runtime", "Where the software runs is joined to the code that created it, so an exploitable path from the internet to data is reported as one finding.")}
<div class="cols c2">
{card("cloud", "Cloud posture (CSPM) — 67 checks", "Read-only collectors for Azure Resource Graph, AWS (ExternalId-protected cross-account role) and Google Cloud Asset Inventory: public storage and databases, open management ports, encryption and TLS, key rotation, logging, managed Kubernetes and serverless, grouped by CIS benchmark section.")}
{card("wheel", "Kubernetes posture (KSPM) — 25 checks", "Pod Security Standards, RBAC (cluster-admin, wildcards, Secret access, escalation verbs), exposure, NetworkPolicy and admission, node versions. The collector's ClusterRole cannot read Secrets.")}
{card("user", "Identities (CIEM) — 14 checks", "Effective privilege across Azure role assignments, AWS IAM (including iam:PassRole escalation), Google Cloud IAM and Kubernetes RBAC: admin rights, MFA, old keys, dormant, external and public principals.")}
{card("pulse", "Runtime (CWPP)", "Falco and Tetragon detections grouped per workload and image, command-line secrets redacted, mapped to MITRE ATT&CK, linked to the repository. Uses your sensors; no kernel agent of its own.")}
</div>
<h3>Attack paths</h3>
<p class="small">An attack path is reported only when one workload combines <b>internet exposure</b>, an <b>exploitable weakness</b> (a critical, high
or known-exploited vulnerability in the linked repository or image, a serious misconfiguration, or a runtime detection) and an
<b>impact</b> (administrative rights or access to a data store, including across accounts through workload identity). Paths are stored as
findings, so they are ranked, ticketed, gated and reported, and they close when any link is broken.</p>
{shot("cloud", h="88mm", caption="<b>Figure 7 — Cloud posture</b> across accounts, with findings linked to the infrastructure-as-code file that created the resource.")}
""", "Cloud and runtime")


def ai():
    page(f"""
{chap("12", "AI application security and AI assistance", "AI is both an attack surface to secure and a tool that makes security teams faster. RAT Flea DevSec treats them separately.")}
<h3 style="margin-top:0">Securing AI applications and coding agents</h3>
<p class="small">22 rules map LLM, agent, RAG and MCP code and configuration to the OWASP Top 10 for LLM Applications (2025) and the OWASP Top 10
for Agentic Applications (2026), with further checks in the CI and supply-chain engines for AI coding agents.</p>
{table(["Risk", "Examples detected"], [
        ["Output handling", "Model output executed as code, used in shell commands or SQL, or rendered as HTML without sanitising"],
        ["Prompt injection and leakage", "Prompts built from request input; secrets placed in system prompts or environment secrets sent to the model"],
        ["Excessive agency", "Agents given unrestricted code, shell or HTTP tools; model or endpoint chosen by the caller; unbounded output"],
        ["Model supply chain", "Unpinned model revisions, trust_remote_code, pickle-based model loading, weights over plain HTTP"],
        ["Agent tooling", "Hidden instructions in agent rule files, approvals switched off, agents acting on untrusted issue text, unpinned or shell-capable MCP servers"]], ["38mm", "auto"])}
<h3>AI that helps the team</h3>
<div class="cols c2">
<div>{table(["Feature", "What it does"], [
        ["Explain & fix", "Impact here, why it matters, step-by-step fix and references"],
        ["Verify with AI", "Model review of uncertain findings with the code around them"],
        ["Triage suggestion", "Evidence for and against, with a suggested verdict"],
        ["Ask RAT Flea DevSec", "Plain-language questions over all findings"],
        ["Executive briefing", "A narrative written only from the dashboard figures"]], ["30mm", "auto"])}</div>
<div class="card t"><h4>Data handling</h4><ul>
<li>Every feature works with <b>no model</b>: a built-in security knowledge base answers, even air-gapped.</li>
<li>Bring your own model: Anthropic, OpenAI, Azure OpenAI, or a <b>local</b> OpenAI-compatible server so data never leaves your network.</li>
<li>Secret values are never sent; tokens are redacted; code is shared only when enabled.</li>
<li>Model answers never change a finding; every request is audited without its content.</li>
</ul></div></div>
<div class="callout"><p><b>Developer tools.</b> <span class="mono">myelin precommit</span> blocks a commit on policy, and <span class="mono">myelin mcp</span> is a
Model Context Protocol server so AI coding assistants can check code, a snippet or a package, and ask for the gate decision before they write anything.</p></div>
""", "AI security")


def console():
    page(f"""
{chap("13", "Console, reporting and evidence", "One console for leadership, security engineering and DevOps, computed from stored scans. Nothing is estimated.")}
{shot("overview", "<b>Figure 8 — Executive overview:</b> posture score, critical and high findings, SLA compliance, mean time to remediate, release-gate pass rate, supply-chain threats, post-quantum readiness and EU CRA items.")}
<div class="cols c2">
<div>{shot("drawer", "<b>Figure 9 — A finding:</b> risk score breakdown, blast radius, verification with the checks behind it, location, framework mapping and the CISA SSVC decision.")}</div>
<div>{shot("graph", "<b>Figure 10 — Risk graph:</b> repositories, vulnerable components and findings, with path tracing and a fix-first list.")}</div>
</div>
<h3>What the console covers</h3>
<div class="cols c3 small">
<div><b>Find</b><br>Findings with natural-language search, repositories and one-click scans, SBOM analysis with combined reports, live
application testing, scanner and VEX intake.</div>
<div><b>Prioritise and fix</b><br>Risk graph, supply-chain defence, vulnerability intelligence, licence governance, remediation campaigns,
triage memory, ticketing.</div>
<div><b>Govern and prove</b><br>Policies and exceptions, artifact integrity, repository posture, cryptography and post-quantum readiness,
compliance, EU CRA, audit log, executive reports.</div>
</div>
""", "Console")
    page(f"""
<div class="kicker">13 · Console, reporting and evidence</div>
<div class="cols c2">
<div>{shot("defence", "<b>Figure 11 — Supply-chain defence:</b> malicious releases, look-alike and hallucinated packages, worm indicators and CI jobs exposing secrets.")}</div>
<div>{shot("compliance", "<b>Figure 12 — Compliance:</b> controls per framework with the findings that bear on them and evidence exports.")}</div>
</div>
<h3>Reports and exports</h3>
{table(["Output", "Contents"], [
        ["<b>Executive report</b>", "Leadership, security and DevOps editions with charts: posture, trends, SLA, top risks and the roadmap (HTML, print-ready PDF, CSV)"],
        ["<b>Compliance report</b>", "Framework controls with open findings, status and evidence references"],
        ["<b>Assessment report</b>", "Per repository or live application: cover, document control, executive summary, framework alignment, CVE register, detailed findings, SBOM and methodology. Internal edition with evidence; external edition safe to share with customers"],
        ["<b>SBOM analysis</b>", "Upload one or many SBOMs; combined reports across projects in HTML, CSV and CycloneDX, with licence normalisation"],
        ["<b>Machine-readable</b>", "SARIF, findings CSV, CycloneDX 1.5 SBOM, CycloneDX 1.6 CBOM, OpenVEX and CycloneDX VEX, CSAF intake, audit trail for any SIEM (JSON lines or CSV)"]], ["32mm", "auto"])}
<h3>Dashboards by role</h3>
<div class="cols c3">
{card("gauge", "Leadership", "Posture score, P0/P1 counts, SLA compliance, MTTR, gate pass rate, 90-day risk history, risk by business unit, EU CRA items.")}
{card("shield", "Security engineering", "Known-exploited, high-EPSS and reachable vulnerabilities, SSVC decisions, secrets, ageing, alert-to-action funnel.")}
{card("pipeline", "DevOps", "Gated runs and decisions, latest blocked runs, repositories by risk with their last gate decision, the upgrade plan.")}
</div>
""", "Reporting")


def integrations():
    page(f"""
{chap("14", "Integrations", "RAT Flea DevSec works with the tools engineering teams already use, in both directions.")}
{table(["Category", "Supported"], [
        ["<b>Source platforms</b>", "GitHub, GitLab, Azure DevOps, Bitbucket, AWS CodeCommit, Google Cloud Source; one-click scans and organisation-wide import, or import from an Excel, Word or CSV list"],
        ["<b>CI systems</b>", "GitHub Actions, Azure Pipelines, GitLab CI, Jenkins, Bitbucket Pipelines, AWS CodeBuild, Google Cloud Build; any runner with Python 3.10+ or a container"],
        ["<b>CD and admission</b>", "Argo CD PreSync gate, protected environments in GitHub, Azure and GitLab, Kyverno admission with signed provenance"],
        ["<b>Ticketing</b>", "Jira Cloud and Data Center, ServiceNow, Azure Boards: one ticket per finding, routed by repository, engine or severity, closed when the fix is verified"],
        ["<b>ChatOps</b>", "Microsoft Teams and Slack webhooks"],
        ["<b>Identity</b>", "Keycloak (bundled), Microsoft Entra ID, Okta; OIDC with MFA and step-up"],
        ["<b>Secrets</b>", "OpenBao (bundled), HashiCorp Vault, environment references"],
        ["<b>Cloud and runtime</b>", "Azure Resource Graph, AWS read-only APIs, Google Cloud Asset Inventory, Kubernetes API, Falco (Falcosidekick), Tetragon"],
        ["<b>Scanner imports</b>", "SARIF 2.1 from any tool; CycloneDX and SPDX SBOMs; Trivy, Grype, Gitleaks, Checkov, Bandit and OWASP ZAP results become the same findings"],
        ["<b>Vulnerability exchange</b>", "OpenVEX and CycloneDX VEX in and out; CSAF 2.0 advisories in, kept as evidence with their SHA-256 digest"],
        ["<b>AI models</b>", "Built-in knowledge base; Anthropic, OpenAI, Azure OpenAI; any OpenAI-compatible local server"],
        ["<b>Developer tools</b>", "Pre-commit hook; MCP server for AI coding assistants; CLI for Windows, macOS and Linux"],
        ["<b>Evidence out</b>", "SIEM export of the audit trail; HTTP API for every console action"]], ["34mm", "auto"])}
{shot("pipelines", h="70mm", caption="<b>Figure 13 — Pipelines:</b> every run gated by policy, with the OWASP Top 10 CI/CD risks across all pipelines.")}
""", "Integrations")


def platform_security():
    page(f"""
{chap("15", "Security of the platform", "A security platform must meet the standard it enforces. These controls are built in, not configured afterwards.")}
{table(["Domain", "Control"], [
        ["<b>Identity</b>", "OIDC single sign-on (Keycloak, Microsoft Entra ID, Okta), MFA enforcement with step-up for sensitive actions, backend-for-frontend sessions with CSRF protection"],
        ["<b>Authorisation</b>", "Role-based permissions (viewer, developer, security lead, auditor, tenant admin, integration) checked on every endpoint"],
        ["<b>Tenant isolation</b>", "PostgreSQL forced row-level security on every tenant table; the application role cannot bypass it; API keys and sessions are bound to one tenant and tenant headers are ignored"],
        ["<b>Secrets</b>", "Source, ITSM, cloud, test-identity and model credentials held in the vault by reference; never written to the database, logs or reports. Detected credentials are reported as live only after an opt-in, read-only check with the provider"],
        ["<b>Audit</b>", "Append-only, hash-chained audit trail; exported evidence signed under four-eyes approval; every AI request, triage decision and policy change recorded"],
        ["<b>Network</b>", "Server-side request forgery guard on every outbound call (private addresses refused unless allowed); live testing locked to verified targets; storage on a separate network"],
        ["<b>Containers</b>", "No-new-privileges, all capabilities dropped, read-only filesystems where possible, pinned base images"],
        ["<b>Supply chain</b>", "Pinned dependencies and actions, its own SBOM, signed release images, and the platform scanned by itself before every release"],
        ["<b>Data handling</b>", "Source fetched read-only and not retained; in CI, code never leaves the runner; secret values never stored or sent to a model"],
        ["<b>Resilience</b>", "Stateless API, durable worker jobs with leases and retries; licence expiry switches to read-only and never deletes data"]], ["28mm", "auto"])}
<div class="cols c3">
{card("lock", "Defence in depth for tenants", "Isolation is enforced twice: in the application and in the database, so an application bug cannot expose another tenant's data.")}
{card("shield", "Least privilege everywhere", "Collectors use read-only roles, the Kubernetes collector cannot read Secrets, and the migration step hands over to a role without bypass rights.")}
{card("check", "Tested isolation", "Automated tests prove that one tenant cannot read, change or delete another tenant's findings, memories or settings.")}
</div>
""", "Platform security")


def deployment():
    page(f"""
{chap("16", "Deployment architecture", "The same images run in every model. Choose by control and connectivity, not by feature set.")}
{fig(D.deployment(), "<b>Figure 14 — Reference on-premises topology</b> (Docker Compose; the Helm chart follows the same layout on Kubernetes).")}
{table(["Model", "For", "Notes"], [
        ["<b>Multi-tenant SaaS</b>", "Fastest start", "Regional hosting; tenants isolated by row-level security"],
        ["<b>Dedicated single-tenant</b>", "Regulated organisations", "Isolated infrastructure and keys per customer"],
        ["<b>On-premises</b>", "Full control inside the customer network", "Docker Compose or Helm on Kubernetes; Windows evaluation script included"],
        ["<b>Air-gapped</b>", "No internet access", "Offline advisory, licence, end-of-life and indicator data in the image; inventories collected elsewhere can be uploaded"]], ["36mm", "44mm", "auto"])}
<div class="cols c2">
{card("rocket", "Start in minutes", "One start script pulls the published images, applies migrations, brands the sign-in page and opens the console. Building from source is optional.")}
{card("server", "Scale with load", "Add API replicas behind the edge and tune scan concurrency; the worker handles background synchronisation and collectors independently.")}
</div>
""", "Deployment")


def compliance():
    page(f"""
{chap("17", "Compliance alignment", "Findings are mapped to the frameworks auditors ask for, so evidence is produced by the platform rather than assembled by hand.")}
{table(["Framework", "Version", "How the platform supports it"], [
        ["OWASP Top 10 · API Security Top 10 · Top 10 CI/CD", "2025 · 2023 · 2022", "Rule mapping on every finding; CI/CD risks shown per pipeline"],
        ["OWASP Top 10 for LLM Applications · for Agentic Applications", "2025 · 2026", "AI and agent security rules"],
        ["CWE Top 25", "2024", "CWE on every applicable finding"],
        ["PCI DSS", "v4.0", "Requirement 6 secure development evidence; known-vulnerability SLAs"],
        ["ISO/IEC 27001", "2022 Annex A", "Secure development, configuration and vulnerability management controls"],
        ["NIST SSDF · NIST SP 800-53", "SP 800-218 v1.1 · Rev. 5", "Practice and control mapping; signed provenance"],
        ["SOC 2 Trust Services Criteria", "2017 (rev. 2022)", "Change management and vulnerability detection evidence"],
        ["CIS Benchmarks", "Docker, Kubernetes, Azure, AWS, Google Cloud", "Cloud and Kubernetes checks grouped by section"],
        ["EU Cyber Resilience Act", "Regulation (EU) 2024/2847", "Article 14 reporting clocks (24 h, 72 h, 14 days); Annex I evidence per product"],
        ["DORA · NIS2", "(EU) 2022/2554 · (EU) 2022/2555", "Management reporting, third-party risk and audit trail"],
        ["OpenSSF OSPS Baseline", "2026.08.28", "19 repository practice checks; unverifiable controls shown as needing attestation"],
        ["MITRE ATT&CK", "Enterprise", "Runtime detections mapped to tactics and techniques"],
        ["Post-quantum readiness", "FIPS 203 / 204 / 205", "Cryptography inventory as a CycloneDX 1.6 CBOM with a migration view"]], ["58mm", "34mm", "auto"])}
<div class="callout"><p>Framework mappings are evidence aids. They show where automated testing bears on a control; they are not a certification,
and EU CRA support is a planning aid rather than legal advice.</p></div>
""", "Compliance")


def roadmap():
    page(f"""
{chap("18", "Implementation roadmap", "A typical rollout reaches an enforced release gate and board reporting within one quarter.")}
{table(["When", "Step", "Owner", "Outcome"], [
        ["Day 1", "Deploy or sign in; connect SSO; import the organisation's repositories in one click", "CISO, Platform", "First findings, reports and dashboards within the hour"],
        ["Week 1", "Add <span class='mono'>myelin scan</span> to CI in audit mode; connect ticketing with routing to teams", "Platform, AppSec", "Baseline posture score, P0/P1 counts and MTTR"],
        ["Weeks 2–4", "Turn on the deployment gate with <span class='mono'>--scope new</span>; approve the first triage memories; fix SSVC Act items and supply-chain findings first", "Engineering, AppSec", "First blocked unsafe release; first audit-ready report"],
        ["Month 2", "Connect cloud accounts and clusters read-only; add runtime sensors; enable model review if wanted", "Platform, Cloud", "Attack paths from code to cloud, ranked"],
        ["Month 3", "Enforce the full gate; multi-user API testing; OSPS Baseline improvements; CRA reporting from the tracker", "CISO, GRC", "Quarterly board report produced by the platform"]], ["17mm", "auto", "26mm", "44mm"])}
<h3>Measures for leadership</h3>
{table(["Metric", "Good direction"], [
        ["Security posture score (0–100)", "Up"], ["Open P0 and P1 findings", "Down"], ["SLA compliance by priority", "Up"],
        ["Mean time to remediate by severity", "Down"], ["Release-gate pass rate", "Up, with blocks falling as quality rises"],
        ["Known-exploited vulnerabilities open", "Zero"], ["Attack paths open", "Down"], ["Supply-chain threats", "Zero"],
        ["Share of findings verified (confirmed or likely real)", "Up as noise is removed"], ["EU CRA reportable items", "Reported on time, every time"]], ["auto", "60mm"])}
<h3>Responsibilities</h3>
<div class="cols c4">
{card("", "CISO", "Accountable for policy, exceptions, board reporting and regulatory reporting.")}
{card("", "Engineering", "Accountable for fixing within SLA and running the gate in every pipeline.")}
{card("", "Application security", "Owns triage, memories, policy content and posture reporting.")}
{card("", "GRC and audit", "Uses reports and the audit trail as evidence; approves exceptions with the CISO.")}
</div>
""", "Roadmap")


def accuracy():
    page(f"""
{chap("19", "Accuracy, limits and transparency", "Trust comes from showing the evidence, measuring accuracy continuously and being clear about limits.")}
<div class="cols c2">
<div>
<h3 style="margin-top:0">How accuracy is maintained</h3>
<ul class="small">
<li><b>Labelled benchmark.</b> A corpus of vulnerable and safe code runs on every change; precision and recall must not regress, and every
safe line must stay silent. Labelled sample cloud accounts and a cluster do the same for cloud, Kubernetes and identity checks.</li>
<li><b>Rule tests.</b> Every rule ships with positive and negative fixtures. Rules are original work.</li>
<li><b>Verification on every finding.</b> Confidence and the checks behind it make uncertain findings visible instead of hiding them.</li>
<li><b>Weekly engine refresh.</b> New vulnerability classes, exploited CVEs, malicious-package campaigns and secret formats are reviewed
each week; changes ship only after the full test suite, lint and export gates pass.</li>
<li><b>Self-scan.</b> The platform scans itself before every release.</li>
</ul></div>
<div>
<h3 style="margin-top:0">Honest limits</h3>
<ul class="small">
<li>Like every automated tool, RAT Flea DevSec can miss business-logic flaws and can report findings that do not apply in a given context.</li>
<li>Reachability is static: dynamic dispatch, reflection and generated code can call a function without naming it, so "not called" lowers
priority but does not close a finding.</li>
<li>Pre-advisory supply-chain signals are indicators for a person to review; only an advisory or indicator match calls a release malicious.</li>
<li>Model reviews are suggestions recorded beside the built-in verdict.</li>
<li>Automated testing supports, but does not establish, compliance.</li>
</ul></div></div>
<h3>Glossary</h3>
{table(["Term", "Meaning"], [
        ["CBOM", "Cryptography Bill of Materials (CycloneDX 1.6)"], ["CISA KEV", "Catalogue of vulnerabilities known to be exploited in the wild"],
        ["EPSS", "Probability that a vulnerability is exploited in the next 30 days (FIRST)"], ["MCP", "Model Context Protocol, used by AI coding assistants"],
        ["Reachability", "Whether first-party code imports a package and calls its vulnerable function"], ["SBOM", "Software Bill of Materials"],
        ["SSVC", "CISA Stakeholder-Specific Vulnerability Categorization"], ["VEX", "Vulnerability Exploitability eXchange: which vulnerabilities do not affect a product"]], ["28mm", "auto"])}
""", "Accuracy")


def closing():
    refs = [
        "Verizon, 2026 Data Breach Investigations Report, May 2026. verizon.com/about/news/breach-industry-wide-dbir-finds",
        "IBM and Ponemon Institute, Cost of a Data Breach Report 2026, July 2026. newsroom.ibm.com",
        "Regulation (EU) 2024/2847 (Cyber Resilience Act), Articles 14 and 64. eur-lex.europa.eu/eli/reg/2024/2847/oj",
        "Regulation (EU) 2022/2554 (DORA), Articles 5 and 28. eur-lex.europa.eu/eli/reg/2022/2554/oj",
        "Directive (EU) 2022/2555 (NIS2), Article 20. eur-lex.europa.eu/eli/dir/2022/2555/oj",
        "CISA, Stakeholder-Specific Vulnerability Categorization (SSVC). cisa.gov",
        "FIRST, Exploit Prediction Scoring System (EPSS). first.org/epss",
        "OpenSSF, Open Source Project Security Baseline. baseline.openssf.org",
        "OWASP Top 10 for LLM Applications 2025 and Top 10 for Agentic Applications 2026. genai.owasp.org"]
    page(f"""
{chap("20", "Licensing, author and references")}
<div class="cols c32">
<div>
<h3 style="margin-top:0">Licensing</h3>
<p class="small">The RAT Flea DevSec Community edition is open-source software under the GNU Affero General Public License v3.0. Commercial licences,
enterprise features, support and service levels are available from the author. Customers own their source code, scan results and reports, and
may share reports with their own customers and auditors. Third-party components are listed in <span class="mono">THIRD-PARTY-NOTICES.md</span>.</p>
<h3>About the author</h3>
<p class="small"><b>Sudheer Kumar</b> is a cybersecurity and enterprise security architect who designs, assesses and transforms security across
enterprise IT, OT/ICS, cloud, SaaS and AI ecosystems. He leads cloud security assessments and compliance audits, and is the author of
<i>Navigating the Digital Frontier: Cyber Security Manager's Handbook</i> (2024). He designed and developed RAT Flea DevSec to give engineering
teams and leadership one trusted, evidence-based view of software and cloud risk.</p>
<h3>References</h3>
<ol class="small" style="margin-left:4.6mm">{"".join(f"<li>{r}</li>" for r in refs)}</ol>
<p class="small" style="color:#8a96a8">Figures from third-party research are quoted as published by their authors and are not RAT Flea DevSec measurements.</p>
</div>
<div><div class="card" style="text-align:center">{qr_svg(DOCS, 34)}<h4 style="margin-top:3mm">Documentation</h4>
<p>{DOCS.replace("https://", "")}</p><h4 style="margin-top:3mm">Source and evaluation</h4><p>{REPO.replace("https://", "")}</p></div></div>
</div>
""", "References")
    page(f"""
<div style="position:absolute;left:18mm;top:18mm;display:flex;align-items:center;gap:3mm">{logo(size="12mm")}
  <div><div style="font:800 14pt 'Inter Display';color:#fff">RAT Flea DevSec</div>
  <div style="font-size:6.8pt;letter-spacing:.24em;color:#7fd8cc">RAT FLEA CYBER</div></div></div>
<div style="position:absolute;left:18mm;right:18mm;top:92mm">
<div class="kicker">Next steps</div>
<h1 style="font-size:32pt;line-height:1.06;color:#fff;margin:3mm 0 8mm">See it on your own code.</h1>
<div class="cols c3">
{card("eye", "Explore", "Documentation, architecture explorer, every rule and the HTTP API, online.")}
{card("rocket", "Run it", "Start the Community edition with one script and scan your first repository in minutes.")}
{card("team", "Evaluate", "A guided two-week evaluation measures your own baseline and improvement.")}
</div></div>
<div style="position:absolute;left:18mm;right:18mm;bottom:22mm;display:flex;gap:6mm;align-items:center">{qr_svg(DOCS, 26)}
<div><div style="color:#fff;font-weight:700;font-size:11pt">{DOCS.replace("https://", "")}</div>
<div style="color:#9fc3d6;font-size:8.6pt">{REPO.replace("https://", "")}</div></div></div>
<div style="position:absolute;left:18mm;right:18mm;bottom:10mm;display:flex;justify-content:space-between;font-size:7.2pt;color:#8fb0c6;border-top:1px solid rgba(255,255,255,.14);padding-top:2.6mm">
<span><b style="color:#fff">{ATTR}.</b></span><span>© 2026 Sudheer Kumar · Community edition under AGPL-3.0</span></div>
""", dark=True, chrome=False)


def build():
    for fn in (cover, control_and_contents, executive, challenge, overview, architecture, engine_pipeline, intelligence, verification,
               triage_memory, supply_chain, policy_gate, cloud, ai, console, integrations, platform_security, deployment, compliance,
               roadmap, accuracy, closing):
        fn()
    total = len(PAGES)
    html = [f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>RAT Flea DevSec — Technical White Paper {VERSION}</title>'
            f'<style>{CSS}</style></head><body>']
    for n, (body, section, dark, chrome) in enumerate(PAGES, 1):
        head = foot = ""
        if chrome:
            head = (f'<div class="rh"><span class="b">{logo(fg=("#F3FAF8" if dark else NAVY), size="4.6mm")}RAT Flea DevSec · Technical white paper</span>'
                    f'<span>{section}</span></div>')
            foot = f'<div class="rf"><span>Version {VERSION} · {DATE} · {ATTR}</span><span>{n:02d} / {total:02d}</span></div>'
        cls, frame = (" dark" if dark else ""), ("inner" if chrome else "full")
        html.append(f'<section class="page{cls}" data-page="{n}">{head}<div class="{frame}">{body}</div>{foot}</section>')
    html.append("</body></html>")
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "index.html"), "w", encoding="utf-8") as fh:
        fh.write("".join(html))
    print(f"wrote {OUT}/index.html ({total} pages)")


if __name__ == "__main__":
    build()

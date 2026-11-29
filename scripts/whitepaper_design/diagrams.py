"""Architecture and flow diagrams for the RAT Flea DevSec technical white paper (inline SVG, drawn from simple shapes).

Copyright (c) 2026 Sudheer Kumar. SPDX-License-Identifier: AGPL-3.0-only.
"""
from html import escape as E

NAVY, DEEP, TEAL, TEAL_D, BLUE, INK, INK2, LINE, SURF, AMBER, RED = (
    "#0b2a4a", "#071322", "#59e3c2", "#0d9488", "#2b5cf0", "#0b1220", "#4a5a72", "#d9e2ec", "#f3f7fa", "#e8a33a", "#d9534f")
FONT = 'font-family="Inter, DejaVu Sans, sans-serif"'


def _t(x, y, s, size=12, w=600, fill=INK, anchor="start"):
    return f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{w}" fill="{fill}" text-anchor="{anchor}" {FONT}>{E(s)}</text>'


def box(x, y, w, h, title, sub=None, fill="#fff", stroke=LINE, tfill=NAVY, sfill=INK2, r=10, ts=13, ss=10.5, center=False):
    out = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="1.3"/>'
    if center:
        cy = y + h / 2 + (0 if sub else 4)
        out += _t(x + w / 2, cy - (6 if sub else 0), title, ts, 700, tfill, "middle")
        if sub:
            out += _t(x + w / 2, cy + 10, sub, ss, 500, sfill, "middle")
    else:
        out += _t(x + 12, y + 8 + ts, title, ts, 700, tfill)
        if sub:
            for i, line in enumerate(sub.split("\n")):
                out += _t(x + 12, y + 14 + ts + ss + i * (ss + 5), line, ss, 500, sfill)
    return out


def pill(x, y, w, s, fill=SURF, stroke=LINE, color=INK, h=22):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}"/>'
            + _t(x + 8, y + h / 2 + 4, s, 10.2, 560, color))


def arrow(x1, y1, x2, y2, color="#8aa0b8", w=1.6, dash=None, head=True):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    m = ' marker-end="url(#ah)"' if head else ""
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{w}"{d}{m}/>'


def svg(w, h, body):
    return (f'<svg viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg" style="width:100%;height:auto;display:block">'
            '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            '<path d="M0 0L10 5L0 10z" fill="#8aa0b8"/></marker>'
            f'<linearGradient id="gp" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{NAVY}"/><stop offset="1" stop-color="{DEEP}"/></linearGradient>'
            '</defs>' + body + '</svg>')


def architecture():
    b = []
    actors = [("Developers & AI agents", "pre-commit · MCP server · CLI"),
              ("CI/CD & GitOps", "myelin scan · gate · admission"),
              ("Security & leadership", "console · dashboards · AI"),
              ("Auditors & customers", "reports · SBOM · VEX")]
    for i, (t, s) in enumerate(actors):
        b.append(box(10 + i * 247, 6, 233, 66, t, s, ts=15, ss=12.5))
        b.append(arrow(126 + i * 247, 74, 126 + i * 247, 100))
    b.append(f'<rect x="10" y="102" width="980" height="46" rx="9" fill="#e9f8f4" stroke="{TEAL}" stroke-width="1.3"/>')
    b.append(_t(26, 131, "Edge", 15, 800, TEAL_D))
    b.append(_t(82, 131, "TLS ingress (Caddy) · SSO: Keycloak, Entra ID, Okta (OIDC, MFA) · tenant-bound API keys", 13, 540, INK))
    b.append(arrow(500, 149, 500, 170))
    b.append('<rect x="10" y="172" width="980" height="452" rx="14" fill="url(#gp)"/>')
    b.append(_t(28, 200, "RAT FLEA DEVSEC PLATFORM", 13.5, 800, TEAL))
    b.append(_t(972, 200, "stateless · scales horizontally · same images everywhere", 12, 500, "#9fb6cf", "end"))
    cols = [
        ("API & console", "FastAPI · RBAC on every call", ["Scan ingest & import", "Findings & triage memory", "Policy & release gate",
                                                          "Reports & exports", "AI assistant & review", "Ticketing & ChatOps", "Hash-chained audit"]),
        ("Scan engine", "runs where the code is", ["SAST · secrets · IaC", "CI & CD posture", "SCA · licences · EOL",
                                                   "Supply-chain defence", "AI & agent security", "Containers · CBOM", "Bundled analysers"]),
        ("Intelligence", "online feeds · offline packs", ["OSV · GitHub · NVD", "CISA KEV · EPSS", "Malicious indicators",
                                                          "Licence DB · 47,047", "End-of-life · 490", "Vulnerable functions", "Weekly refresh"]),
        ("Worker & collectors", "durable jobs · leases", ["Advisory sync", "SBOM re-match", "Scheduled scans",
                                                          "Cloud collectors", "Kubernetes (no Secrets)", "Falco · Tetragon", "Live API testing"]),
    ]
    for i, (t, s, items) in enumerate(cols):
        x = 26 + i * 240
        b.append(f'<rect x="{x}" y="214" width="228" height="396" rx="10" fill="rgba(255,255,255,0.06)" stroke="rgba(255,255,255,0.18)"/>')
        b.append(_t(x + 14, 242, t, 16, 760, "#ffffff"))
        b.append(_t(x + 14, 262, s, 12, 500, "#9fb6cf"))
        for j, it in enumerate(items):
            b.append(f'<rect x="{x + 12}" y="{276 + j * 47}" width="204" height="38" rx="7" fill="rgba(89,227,194,0.10)" stroke="rgba(89,227,194,0.38)"/>')
            b.append(_t(x + 24, 300 + j * 47, it, 13, 580, "#e6f2f5"))
    b.append(arrow(500, 625, 500, 646))
    data = [("PostgreSQL 16", "row-level security"), ("OpenBao / Vault", "credentials by reference"),
            ("Offline packs", "advisories · licences · EOL"), ("Audit chain", "hash-linked · SIEM export")]
    for i, (t, s) in enumerate(data):
        b.append(box(10 + i * 247, 648, 233, 64, t, s, fill="#f6f9fc", ts=15, ss=12.5))
    integ = [("Source platforms", "GitHub · GitLab · Azure\nBitbucket · AWS · GCP"),
             ("ITSM & ChatOps", "Jira · ServiceNow\nAzure Boards · Teams · Slack"),
             ("Cloud & runtime", "Azure · AWS · GCP\nKubernetes · Falco"),
             ("Release control", "Argo CD · environments\nadmission reports"),
             ("Evidence out", "SIEM · SBOM · VEX\nCSAF · reports")]
    b.append(_t(10, 740, "INTEGRATIONS", 13, 800, INK2))
    for i, (t, s) in enumerate(integ):
        b.append(box(10 + i * 197, 750, 185, 84, t, s, fill="#fff", ts=14, ss=11.8))
    return svg(1000, 840, "".join(b))


def scan_pipeline():
    steps = [("1 Discover", "files, languages,\nmanifests, lockfiles"), ("2 Resolve", "dependency tree,\ndirect vs transitive"),
             ("3 Analyse", "15 engines and bundled\nanalysers in parallel"), ("4 Match", "advisories online or\nfrom the offline pack"),
             ("5 Reach", "is the vulnerable\nfunction called?"), ("6 Score", "risk score, EPSS, KEV,\nexposure, SSVC"),
             ("7 Verify", "confidence and verdict\nwith the checks behind it"), ("8 De-duplicate", "one finding per issue\nacross engines"),
             ("9 Remember", "approved triage\nmemories applied"), ("10 Decide", "policy: pass, warn\nor block; evidence out")]
    b = []
    for i, (t, s) in enumerate(steps):
        row, col = divmod(i, 5)
        x, y = 6 + col * 198, 14 + row * 132
        hl = i in (4, 6, 8)
        b.append(box(x, y, 180, 104, t, s, fill="#e9f8f4" if hl else "#fff", stroke=TEAL if hl else LINE,
                     tfill=TEAL_D if hl else NAVY, ts=16, ss=13))
        if col < 4:
            b.append(arrow(x + 181, y + 52, x + 196, y + 52))
    b.append('<path d="M 890 122 C 890 136, 98 128, 98 142" fill="none" stroke="#8aa0b8" stroke-width="1.6" marker-end="url(#ah)"/>')
    b.append(_t(10, 282, "Highlighted: added in release 1.10 (function-level reachability, built-in verification, triage memory).", 13, 540, INK2))
    return svg(1000, 292, "".join(b))


def intelligence():
    b = []
    src = [("OSV & GitHub", "reviewed advisories"), ("NVD CVE 2.0", "CVSS, CWE, CPE"),
           ("CISA KEV · EPSS", "exploited · probability"), ("Package registries", "licences, release dates"),
           ("endoflife.date", "runtimes, frameworks, OS"), ("Malicious indicators", "MAL- advisories, pack")]
    for i, (t, s) in enumerate(src):
        b.append(box(6, 6 + i * 64, 260, 56, t, s, ts=15, ss=12.5))
        b.append(arrow(268, 34 + i * 64, 330, 196, dash="3 3"))
    b.append('<rect x="334" y="100" width="300" height="192" rx="12" fill="url(#gp)"/>')
    b.append(_t(352, 130, "Build & refresh", 17, 760, "#fff"))
    for j, s in enumerate(["Weekly engine refresh: analyser", "releases, new advisories, KEV,", "licence and end-of-life deltas,",
                           "reviewed before release", "Offline pack built per release", "SHA-256 checksum on every file"]):
        b.append(_t(352, 156 + j * 21, s, 13, 520, "#cfe3ef"))
    b.append(arrow(636, 150, 700, 90))
    b.append(arrow(636, 250, 700, 300))
    b.append(box(704, 18, 290, 128, "Online mode", "live OSV and registry queries,\ncached; newest advisories and\nrelease ages; licence-text fallback", fill="#fff", ts=16, ss=13))
    b.append(box(704, 234, 290, 128, "Offline · air-gapped", "advisory pack, licence DB, EOL\nand indicator data in the image;\nno outbound connection needed",
                 fill="#e9f8f4", stroke=TEAL, tfill=TEAL_D, ts=16, ss=13))
    return svg(1000, 392, "".join(b))


def gate_flow():
    b = []
    st = [("Commit", "developer or agent"), ("Scan", "CI or console"), ("Upload", "findings + SBOM"), ("Policy", "YAML or Rego"),
          ("Decision", "pass · warn · block"), ("Deploy gate", "exact commit"), ("Deploy", "approved release")]
    for i, (t, s) in enumerate(st):
        x = 4 + i * 142
        hl = i in (4, 5)
        b.append(box(x, 10, 130, 78, t, s, fill="#e9f8f4" if hl else "#fff", stroke=TEAL if hl else LINE, tfill=TEAL_D if hl else NAVY,
                     ts=16, ss=11.6, center=True))
        if i < 6:
            b.append(arrow(x + 131, 49, x + 141, 49))
    b.append(f'<rect x="6" y="104" width="988" height="42" rx="8" fill="#f6f9fc" stroke="{LINE}"/>')
    b.append(_t(20, 131, "Blocks: unscanned commit · required engine missing · new policy violation  →  ticket, AutoFix PR, re-scan closes", 13.4, 560, INK))
    return svg(1000, 152, "".join(b))


def deployment():
    b = []
    b.append(f'<rect x="6" y="6" width="988" height="62" rx="10" fill="#fff" stroke="{LINE}"/>')
    b.append(_t(22, 32, "Browsers · CLI · CI runners · webhooks", 16, 720, NAVY))
    b.append(_t(22, 54, "HTTPS only · the console is one self-contained page, no third-party scripts or fonts", 12.6, 500, INK2))
    b.append(arrow(500, 70, 500, 94))
    nets = [(96, "edge network", BLUE, "#eef4fb", "#bcd0e6",
             [("edge · Caddy 2", "TLS termination\n:8443 app · :8444 IdP", False), ("Keycloak 26", "OIDC, MFA, branded\nsign-in or federation", False),
              ("myelin-api", "API + console\nstateless, scale out", True), ("OWASP ZAP", "optional deep DAST\nno published port", False)]),
            (282, "data network · not reachable from the edge", TEAL_D, "#f3f7f5", "#b9dcd2",
             [("PostgreSQL 16", "forced row-level security\nNOBYPASSRLS role", False), ("OpenBao 2.x", "credentials by reference\nnever in the database", False),
              ("myelin-worker", "sync, scans, collectors\nleases and retries", True), ("migrate", "one-shot schema migration\nthen least privilege", False)])]
    for y, label, col, fill, stroke, items in nets:
        b.append(f'<rect x="6" y="{y}" width="988" height="160" rx="12" fill="{fill}" stroke="{stroke}" stroke-dasharray="5 4"/>')
        b.append(_t(22, y + 24, label, 13.5, 800, col))
        for i, (t, s2, hl) in enumerate(items):
            b.append(box(20 + i * 243, y + 38, 230, 108, t, s2, fill="#e9f8f4" if hl else "#fff", stroke=TEAL if hl else LINE,
                         tfill=TEAL_D if hl else NAVY, ts=16, ss=13))
    b.append(arrow(626, 258, 626, 280))
    b.append(_t(6, 470, "All containers: no-new-privileges, capabilities dropped, read-only filesystems where possible.", 13, 520, INK2))
    return svg(1000, 480, "".join(b))


def verdict_ladder():
    segs = [("Likely false positive", "< 40%", "#e7f6ef", "#2e7d5b"), ("Needs review", "40–69%", "#f4f6f9", INK2),
            ("Likely real", "70–89%", "#fdf1df", "#a8660b"), ("Confirmed", "90%+ · proven", "#fde7e6", "#b42318")]
    b = []
    for i, (t, s, f, c) in enumerate(segs):
        x = 4 + i * 248
        b.append(f'<rect x="{x}" y="6" width="240" height="58" rx="9" fill="{f}" stroke="{c}" stroke-opacity=".4"/>')
        b.append(_t(x + 120, 31, t, 13.4, 750, c, "middle"))
        b.append(_t(x + 120, 50, s, 10.6, 560, INK2, "middle"))
    b.append(arrow(10, 80, 990, 80, color="#9aa9bb"))
    b.append(_t(10, 98, "evidence against: test or fixture code, placeholder, vulnerable function not called, dev-only dependency", 10, 520, INK2))
    b.append(_t(990, 98, "evidence for: data flow traced, function called, KEV, live credential, reproduced attack", 10, 520, INK2, "end"))
    return svg(1000, 106, "".join(b))


def axios_timeline():
    b = []
    b.append(arrow(20, 70, 980, 70, color="#9aa9bb", w=2))
    ev = [(30, "T − 18 h", "New package with a", "postinstall dropper staged", INK2),
          (275, "T 0", "Hijacked maintainer", "publishes releases using it", RED),
          (520, "T + minutes", "Flagged on resolve: NM-SUP-013,", "NM-SUP-012, NM-SUP-011", TEAL_D),
          (770, "T + hours", "Advisory published;", "NM-SUP-001 follows", BLUE)]
    for x, t, l1, l2, c in ev:
        b.append(f'<circle cx="{x + 10}" cy="70" r="8" fill="{c}"/>')
        b.append(_t(x - 10, 44, t, 16, 800, c))
        b.append(_t(x - 10, 100, l1, 12.6, 560, INK))
        b.append(_t(x - 10, 118, l2, 12.6, 560, INK))
    return svg(1000, 128, "".join(b))

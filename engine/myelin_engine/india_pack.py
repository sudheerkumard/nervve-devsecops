# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Evidence packs for Indian regulation: CERT-In bill-of-materials guidelines, RBI, SEBI CSCRF and the DPDP Act and Rules.

What a scan can show is separated from what only your organisation can show. Each control is one of:
  evidence       scan results support it (the area was tested and nothing open contradicts it)
  partial        some of it is supported
  gap            open findings, or a required field missing from the SBOM, contradict it
  your_evidence  an organisational control no scan can see (policy, contracts, backups); the pack lists it so it is not forgotten
Control titles are short summaries written for this product, not the regulators' text. References name the published
instruments. This is a readiness aid and not legal advice, an audit opinion or a certificate.
"""
from collections import Counter
from datetime import datetime, timezone

DPDP_EFFECTIVE = datetime(2027, 5, 13, tzinfo=timezone.utc)      # operational provisions, 18 months after the Rules were notified
SOURCES = {
    "certin": "CERT-In, Technical Guidelines on SBOM, QBOM and CBOM, AIBOM and HBOM, version 2.0 (9 July 2025)",
    "rbi": "RBI Advisory No. 11/2024 on the CERT-In SBOM guidelines (November 2024)",
    "sebi": "SEBI Cybersecurity and Cyber Resilience Framework (CSCRF), circular of 20 August 2024, with later clarifications",
    "dpdp": "Digital Personal Data Protection Act 2023, section 8, and the DPDP Rules 2025, rules 6 and 7",
}
# Component-level fields we can check in a CycloneDX SBOM. This is a subset of the minimum fields the guidelines list,
# and the pack says so; it never claims the full list.
COMPONENT_FIELDS = [
    ("name", "Component name", lambda c: bool(c.get("name"))),
    ("version", "Component version", lambda c: bool(c.get("version"))),
    ("supplier", "Supplier", lambda c: bool(c.get("supplier") or c.get("publisher") or c.get("author"))),
    ("identifier", "Unique identifier (package URL or CPE)", lambda c: bool(c.get("purl") or c.get("cpe"))),
    ("licence", "Licence", lambda c: bool(c.get("licenses"))),
    ("hash", "Checksum", lambda c: bool(c.get("hashes"))),
    ("type", "Component type", lambda c: bool(c.get("type"))),
    ("dependency", "Direct or transitive", lambda c: any(p.get("name") == "myelin:dependency" for p in c.get("properties") or [])),
]
CRYPTO_CWE = {"CWE-327", "CWE-326", "CWE-328", "CWE-319", "CWE-311", "CWE-312", "CWE-295", "CWE-338", "CWE-916"}


def sbom_fields(sbom: dict | None) -> dict:
    comps = (sbom or {}).get("components") or []
    rows = []
    for key, label, test in COMPONENT_FIELDS:
        have = sum(1 for c in comps if test(c))
        pct = round(100 * have / len(comps)) if comps else 0
        rows.append({"field": key, "label": label, "have": have, "of": len(comps), "pct": pct,
                     "status": "met" if comps and have == len(comps) else "partial" if have else "missing"})
    meta = (sbom or {}).get("metadata") or {}
    doc = [("SBOM format and version", bool((sbom or {}).get("bomFormat") and (sbom or {}).get("specVersion"))),
           ("SBOM timestamp", bool(meta.get("timestamp"))),
           ("SBOM author or tool", bool(meta.get("tools") or meta.get("authors"))),
           ("Subject of the SBOM", bool(meta.get("component")))]
    return {"components": len(comps), "rows": rows, "document": [{"label": a, "present": b} for a, b in doc]}


def _ctl(cid, title, status, detail, source):
    return {"id": cid, "title": title, "status": status, "detail": detail, "source": source}


def build(records: list[dict], now: datetime | None = None) -> dict:
    """records: [{repo, sbom, findings (open), engines (engines that completed)}], one per repository in scope."""
    now = now or datetime.now(timezone.utc)
    repos = [r for r in records]
    engines = set().union(*[set(r.get("engines") or []) for r in repos]) if repos else set()
    fs = [f for r in repos for f in r.get("findings") or []]
    by_eng = Counter(f.get("engine") for f in fs)
    combined = {"components": [c for r in repos for c in ((r.get("sbom") or {}).get("components") or [])]}
    first = next((r.get("sbom") for r in repos if r.get("sbom")), {}) or {}
    fields = sbom_fields({**first, "components": combined["components"]})
    missing = [r["label"] for r in fields["rows"] if r["status"] == "missing"]
    partial = [r["label"] for r in fields["rows"] if r["status"] == "partial"]
    sbom_status = "gap" if missing else "partial" if partial else "evidence"
    sbom_detail = (f"{fields['components']} components checked. " + (f"Missing for every component: {', '.join(missing)}. " if missing else "")
                   + (f"Present for only some: {', '.join(partial)}. " if partial else "")
                   + "Only the fields this product can check are covered, not every field the guidelines list.") if repos else \
        "No repository has been scanned yet."
    ran = lambda *e: all(x in engines for x in e)  # noqa: E731
    scanned = bool(repos)

    def tested(engine, label, open_n, fix):
        if not scanned or engine not in engines:
            return "your_evidence", f"The {label} scan has not run on these repositories."
        return ("gap", f"{open_n} open finding{'s' if open_n != 1 else ''}. {fix}") if open_n else ("evidence", "Scanned, nothing open.")

    certin = [
        _ctl("sbom-fields", "SBOM carries the minimum data fields", sbom_status if scanned else "your_evidence", sbom_detail,
             "SBOM export (CycloneDX)"),
        _ctl("sbom-format", "SBOM is machine-readable in a standard format", "evidence" if first.get("bomFormat") else "your_evidence",
             "CycloneDX JSON; SPDX can be imported." if first.get("bomFormat") else "No SBOM yet.", "SBOM export"),
        _ctl("vuln-link", "Known vulnerabilities and their status are tied to the SBOM", "evidence" if ran("sca") else "your_evidence",
             "Findings carry the component package URL; OpenVEX and CycloneDX VEX can be exported from triage decisions." if ran("sca")
             else "Dependency scan has not run.", "SCA, VEX export"),
        _ctl("cbom", "Cryptographic BOM", "evidence" if scanned else "your_evidence",
             "A CycloneDX CBOM with post-quantum readiness is produced per repository (Cryptography page).", "CBOM export"),
        _ctl("aibom", "AI BOM", "evidence" if "aibom" in engines else "your_evidence",
             "Models, prompts, agents and MCP servers are inventoried." if "aibom" in engines else "AI component scan has not run.", "AI-BOM engine"),
        _ctl("qbom-hbom", "Quantum BOM and hardware BOM", "your_evidence",
             "This product does not produce a quantum BOM or a hardware BOM. Firmware and driver components found in scans appear in the SBOM.",
             "not covered"),
    ]
    rbi = [
        _ctl("rbi-sbom", "Software bills of materials kept in line with the CERT-In guidelines", sbom_status if scanned else "your_evidence",
             "Same result as the CERT-In SBOM field check above.", "SBOM export"),
        _ctl("rbi-vapt", "Application vulnerability assessment evidence", "evidence" if engines & {"sast", "sca", "dast"} else "your_evidence",
             "Static, dependency and live-application testing results are stored with dates." if engines & {"sast", "sca", "dast"}
             else "No assessment has run.", "SAST, SCA, DAST"),
        _ctl("rbi-vendor", "Software supplied by vendors comes with an SBOM", "your_evidence",
             "Import a vendor's CycloneDX or SPDX SBOM on the SBOM analysis page to check it against the same fields.", "SBOM analysis"),
    ]
    sebi = [
        _ctl("GV.SC", "Software supply-chain risk is identified and managed", *tested("supply", "supply-chain", by_eng.get("supply", 0),
             "Review package and pipeline risks."), "Supply-chain and SCA engines"),
        _ctl("sebi-sbom", "SBOM maintained for software the entity builds or buys", sbom_status if scanned else "your_evidence",
             sbom_detail if scanned else "No repository has been scanned yet.", "SBOM export"),
        _ctl("sebi-sdlc", "Secure development practices in the pipeline", *tested("cicd", "pipeline", by_eng.get("cicd", 0),
             "Fix pipeline weaknesses."), "CI/CD engine"),
        _ctl("sebi-vuln", "Vulnerability assessment of applications", *tested("sast", "code", by_eng.get("sast", 0), "Fix code weaknesses."),
             "SAST, SCA"),
        _ctl("sebi-audit", "Independent cyber audit and penetration testing", "your_evidence",
             "Performed by an auditor. Import their findings (SARIF) to track them beside scan results.", "Scanner import"),
    ]
    crypto_open = sum(1 for f in fs if str(f.get("cwe") or "").upper() in CRYPTO_CWE)
    secrets_open = by_eng.get("secrets", 0)
    priv_open = by_eng.get("privacy", 0)
    dpdp = [
        _ctl("r6-protect", "Personal data is encrypted, masked or tokenised", ("gap" if (priv_open or crypto_open) else "evidence") if ran("privacy") else "your_evidence",
             (f"{priv_open} privacy and {crypto_open} cryptography findings open." if (priv_open or crypto_open) else "Personal-data and cryptography checks ran with nothing open.")
             if ran("privacy") else "The privacy scan has not run.", "Privacy and SAST engines"),
        _ctl("r6-secrets", "Credentials and keys are not exposed", *tested("secrets", "secrets", secrets_open, "Rotate and remove them."), "Secrets engine"),
        _ctl("r6-access", "Access to personal data is controlled", "evidence" if "sast" in engines and not any(
             f.get("owasp") and any(k in str(f.get("owasp")) for k in ("A01", "A07")) for f in fs) else "partial" if "sast" in engines else "your_evidence",
             "Code is checked for access-control and authentication weaknesses; who has access in practice is your evidence.",
             "SAST, IAM review"),
        _ctl("r6-logs", "Access is logged, monitored, and logs kept for at least one year", "your_evidence",
             "Cloud logging configuration is checked by the cloud posture engine; retention and review are your evidence.", "CSPM, your logging"),
        _ctl("r6-continuity", "Backups and continuity measures", "your_evidence", "Organisational control.", "your records"),
        _ctl("r6-processors", "Contracts with processors require equal safeguards", "your_evidence", "Organisational control.", "your contracts"),
        _ctl("r7-breach", "Breach intimation: to affected individuals and the Board, with a detailed report within 72 hours",
             "your_evidence", "A process and a named owner are needed. The scan records, with dates, when you became aware of each vulnerability.",
             "your incident process"),
    ]
    sections = [("certin", "CERT-In bill of materials guidelines", certin), ("rbi", "RBI", rbi),
                ("sebi", "SEBI CSCRF", sebi), ("dpdp", "DPDP Act and Rules", dpdp)]
    out = []
    for sid, title, ctls in sections:
        c = Counter(x["status"] for x in ctls)
        out.append({"id": sid, "title": title, "reference": SOURCES[sid], "controls": ctls,
                    "counts": {k: c.get(k, 0) for k in ("evidence", "partial", "gap", "your_evidence")}})
    return {"generated_at": now.isoformat(), "repositories": len(repos), "sbom": fields, "sections": out,
            "dpdp_effective": DPDP_EFFECTIVE.date().isoformat(), "dpdp_days_to_go": max((DPDP_EFFECTIVE - now).days, 0),
            "legal_advice": False,
            "note": "A readiness aid. 'Evidence' means scan results support a control; it is not a certificate or an audit opinion. "
                    "Organisational controls are listed so they are not forgotten."}


# ------------------------------------------------------------------------------------------ document
LABEL = {"evidence": "Scan evidence", "partial": "Partly", "gap": "Gap", "your_evidence": "Your evidence needed"}
COLOUR = {"evidence": "#1f7a3d", "partial": "#9a6a00", "gap": "#a8322d", "your_evidence": "#55544f"}


def render(data: dict, *, issuer: str = "", title: str = "Indian regulatory readiness", prepared_for: str = "",
           classification: str = "Confidential", now: datetime | None = None) -> str:
    """A document to hand to a risk or compliance team. Plain sentences, one table per instrument, a closing section on
    what the scan cannot show."""
    from html import escape as e
    from .sbom_report_enterprise import CSS
    now = now or datetime.now(timezone.utc)
    secs = []
    for s in data["sections"]:
        rows = "".join(f"<tr><td><b>{e(c['title'])}</b><div class='muted'>{e(c['source'])}</div></td>"
                       f"<td><span style='color:{COLOUR[c['status']]};font-weight:600'>{LABEL[c['status']]}</span></td>"
                       f"<td>{e(c['detail'])}</td></tr>" for c in s["controls"])
        k = s["counts"]
        secs.append(f"<h2>{e(s['title'])}</h2><p class='muted'>{e(s['reference'])}.</p>"
                    f"<p>{k['evidence']} supported by scan evidence, {k['partial']} partly, {k['gap']} with a gap, "
                    f"{k['your_evidence']} that need your own evidence.</p>"
                    f"<table><thead><tr><th style='width:34%'>Control</th><th style='width:15%'>Status</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table>")
    f = data["sbom"]
    frows = "".join(f"<tr><td>{e(r['label'])}</td><td>{r['have']} of {r['of']}</td><td>{r['pct']}%</td></tr>" for r in f["rows"])
    drows = "".join(f"<tr><td>{e(r['label'])}</td><td>{'Present' if r['present'] else 'Missing'}</td></tr>" for r in f["document"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(title)}</title><style>{CSS}
table{{width:100%;border-collapse:collapse;margin:8px 0 18px}}th,td{{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top;font-size:12.5px}}
.muted{{color:var(--mute);font-size:12px}}</style></head><body><div class="sheet">
<p class="muted">{e(issuer)} {('· Prepared for ' + e(prepared_for)) if prepared_for else ''} · {e(classification)} · {now.strftime('%d %B %Y')}</p>
<h1>{e(title)}</h1>
<p>This document shows what automated scanning of {data['repositories']} repositor{'y' if data['repositories'] == 1 else 'ies'} supports against Indian requirements
on software bills of materials, vulnerability management and personal-data security. It is a readiness aid, not an audit opinion or a certificate.
The DPDP operational provisions apply from {e(data['dpdp_effective'])} ({data['dpdp_days_to_go']} days from the date of this document).</p>
{''.join(secs)}
<h2>Appendix: SBOM fields checked</h2>
<p class="muted">A subset of the fields the CERT-In guidelines list. Fields this product cannot check are not claimed.</p>
<table><thead><tr><th>Field</th><th>Components with it</th><th>Share</th></tr></thead><tbody>{frows}</tbody></table>
<table><thead><tr><th>SBOM document</th><th>State</th></tr></thead><tbody>{drows}</tbody></table>
<h2>What a scan cannot show</h2>
<p>Policies, contracts with processors, backup and recovery arrangements, log retention and review, the breach-response process, independent audits and
penetration tests. Controls marked "Your evidence needed" are those. {e(data['note'])}</p>
<p class="muted">RAT Flea DevSec Product designed and developed by <a href="https://ratfleacyber.com">RAT Flea Cyber</a>.</p></div></body></html>"""

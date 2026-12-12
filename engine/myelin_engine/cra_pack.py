# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Draft notifications for the EU Cyber Resilience Act, Article 14 (actively exploited vulnerabilities).

For one finding the pack produces the three submissions in order (early warning, vulnerability notification, final
report), each as a short document with every section either filled from what the scan knows or marked as still to
complete by a person. Nothing is submitted anywhere: the drafts are text for a human to check and send through the
reporting channel the regulation names. Section headings follow what Article 14(2) says each submission contains,
written here in our own words. This is a drafting aid, not legal advice.
"""
from datetime import timedelta

STAGES = ("early_warning", "notification", "final_report")
TITLES = {"early_warning": "Early warning", "notification": "Vulnerability notification", "final_report": "Final report"}
HOURS = {"early_warning": 24, "notification": 72}
TODO = "[to complete: {}]"


def _sec(heading, text=None, need=None):
    """A section: filled when we know the text, otherwise a visible placeholder naming what a person must add."""
    if text:
        return {"heading": heading, "text": text, "status": "filled"}
    return {"heading": heading, "text": TODO.format(need or "add details"), "status": "to_complete"}


def _evidence(f):
    bits = []
    if f.get("kev"):
        bits.append("the vulnerability is listed in CISA's Known Exploited Vulnerabilities catalogue")
    if f.get("malicious"):
        bits.append("the affected release or package is recorded as malicious")
    return "; ".join(bits)


def _severity(f):
    parts = [f"severity {f['severity']}"] if f.get("severity") else []
    if f.get("cvss"):
        parts.append(f"CVSS {f['cvss']}")
    if f.get("epss") is not None:
        parts.append(f"exploit probability (EPSS) {float(f['epss']):.0%}")
    return ", ".join(parts)


def _fix(f):
    if f.get("fixed_version"):
        return f"Upgrade {f.get('package') or 'the affected component'} to {f['fixed_version']} or later."
    return ""


def draft(stage: str, f: dict, *, manufacturer: str, product: str | None = None, contact: str = "",
          aware_at=None, due=None, now=None) -> dict:
    if stage not in STAGES:
        raise ValueError(f"stage must be one of {', '.join(STAGES)}")
    product = product or f.get("repo") or "the product"
    vid = f.get("cve") or f.get("vuln_id") or f.get("rule_id") or f.get("id")
    what = f"{f.get('title', vid)}" + (f" ({vid})" if vid and vid not in str(f.get("title", "")) else "")
    ev = _evidence(f)
    head = [_sec("Manufacturer", manufacturer), _sec("Product", product),
            _sec("Vulnerability", what), _sec("Contact for this report", contact, "name and address of the person who answers questions")]
    if stage == "early_warning":
        body = [
            _sec("Why this is reportable", ("Active exploitation is indicated: " + ev + ".") if ev else None,
                 "the evidence that the vulnerability is being actively exploited"),
            _sec("Suspected unlawful or malicious action", "The vulnerability is recorded as malicious." if f.get("malicious") else None,
                 "whether you suspect the exploitation is the result of unlawful or malicious acts"),
            _sec("Member States where the product is made available", None, "the Member States in which the product is on the market"),
        ]
    elif stage == "notification":
        body = [
            _sec("About the product", f"{product}. Component affected: {f.get('package') or 'n/a'}"
                 + (f" {f['version']}" if f.get("version") else "") + ".", "what the product is and who uses it"),
            _sec("Nature of the vulnerability and of the exploitation", f"{what}. {_severity(f)}." + (f" Evidence of exploitation: {ev}." if ev else ""),
                 "general nature of the vulnerability and of the exploit"),
            _sec("Corrective or mitigating measures taken", _fix(f) or None, "what you have already done or are doing"),
            _sec("Measures users can take", _fix(f) or None, "what users should do now (update, disable a feature, restrict exposure)"),
            _sec("How sensitive the information is", None, "how sensitive you consider this report to be"),
        ]
    else:
        body = [
            _sec("Description of the vulnerability", f"{what}. {_severity(f)}.", "description including severity and impact"),
            _sec("Information about the malicious actor", None, "what is known about who exploited it, or state that nothing is known"),
            _sec("Security update or corrective measure", _fix(f) or None, "details of the update or other measure that fixes it"),
            _sec("Date the fix was made available", (f.get("fixed_at") or "")[:10] or None, "when the update was released to users"),
        ]
    secs = head + body
    todo = sum(s["status"] == "to_complete" for s in secs)
    lines = [f"# {TITLES[stage]}: {product}", "",
             "DRAFT prepared by RAT Flea DevSec. Not submitted. Check every section, complete the marked ones and send it through "
             "the reporting channel the regulation names.", ""]
    if aware_at:
        lines.append(f"Manufacturer became aware: {aware_at}")
    if due:
        lines.append(f"Submission due: {due}")
    if aware_at or due:
        lines.append("")
    for s in secs:
        lines += [f"## {s['heading']}", s["text"], ""]
    return {"stage": stage, "title": TITLES[stage], "sections": secs, "to_complete": todo, "markdown": "\n".join(lines),
            "legal_advice": False}


def due_times(aware_at, fixed_at=None):
    out = {s: (aware_at + timedelta(hours=h)) for s, h in HOURS.items()}
    out["final_report"] = fixed_at + timedelta(days=14) if fixed_at else None
    return out

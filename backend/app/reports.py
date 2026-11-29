# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Downloadable executive and compliance reports, built from the same figures as the console dashboards.

Every number comes from the stored scans of the signed-in tenant (the /api/summary and /api/compliance data).
Reports are single self-contained HTML files (print to PDF from the browser) or CSV.
"""
from __future__ import annotations

import time
from html import escape

from myelin_engine import __version__
from myelin_engine.brand import HEADER_CSS, report_footer, report_header

AUDIENCES = {
    "leadership": "Leadership",
    "security": "Security engineering",
    "devops": "DevOps",
}
SEVS = ["critical", "high", "medium", "low"]
SEVC = {"critical": "#c81e3a", "high": "#d4570c", "medium": "#a87700", "low": "#0a78b5", "info": "#64748b"}
_CSS = """body{font:13px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#0b1a30;margin:24px auto;max-width:1100px;padding:0 18px}
h2{font-size:16px;margin:26px 0 8px;padding-bottom:4px;border-bottom:2px solid #e2e8f0}h3{font-size:13.5px;margin:14px 0 6px}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;table-layout:fixed}th,td{border-bottom:1px solid #e2e8f0;padding:6px 8px;text-align:left;
vertical-align:top;overflow-wrap:anywhere}th{background:#f2f5fa;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#46566e}
.muted{color:#64748b}.small{font-size:11.5px}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:12px 0}
.kpi{border:1px solid #e2e8f0;border-radius:10px;padding:10px 12px}.kpi b{display:block;font-size:22px}.kpi span{font-size:11.5px;color:#46566e}
.chip{display:inline-block;border-radius:999px;padding:1px 8px;font-size:11px;border:1px solid #cfd7e3}
.sev{font-weight:700;text-transform:uppercase;font-size:10.5px}.pass{color:#05916a}.at_risk{color:#a87700}.fail{color:#c81e3a}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:#eef2f7}.bar i{display:block;height:100%}
.row{display:grid;grid-template-columns:200px 1fr 70px;gap:10px;align-items:center;margin:5px 0}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:18px}.toc a{margin-right:14px}
.lead{font-size:14px;background:#f2f5fa;border-left:4px solid #0b2a4a;padding:10px 14px;border-radius:6px}
@media print{body{margin:8mm}h2{break-after:avoid}tr,.kpi,.row{break-inside:avoid}.noprint{display:none}}"""


def _e(x) -> str:
    return escape("" if x is None else str(x))


def _n(x) -> str:
    try:
        return f"{int(x):,}"
    except (TypeError, ValueError):
        return "—" if x is None else _e(x)


def _pct(x) -> str:
    try:
        return f"{float(x) * 100:.1f}%"
    except (TypeError, ValueError):
        return "—"


def _kpi(value, label, note="", color=""):
    style = f' style="color:{color}"' if color else ""
    return f'<div class="kpi"><b{style}>{value}</b><span>{_e(label)}</span><div class="muted small">{note}</div></div>'


def _bars(rows: list[tuple[str, dict]], keys: list[str], colors: list[str], total_label=lambda r: "") -> str:
    """Horizontal stacked bars, one row per (label, {key: value})."""
    if not rows:
        return '<p class="muted small">No data yet.</p>'
    top = max((sum(v.get(k, 0) or 0 for k in keys) for _, v in rows), default=0) or 1
    out = []
    for label, v in rows:
        tot = sum(v.get(k, 0) or 0 for k in keys)
        segs = "".join(f'<i style="width:{(v.get(k, 0) or 0) / top * 100:.2f}%;background:{c}" title="{_e(k)}: {v.get(k, 0)}"></i>'
                       for k, c in zip(keys, colors))
        out.append(f'<div class="row"><div class="small">{_e(label)}</div><div class="bar">{segs}</div>'
                   f'<div class="small" style="text-align:right"><b>{_n(tot)}</b> {total_label(v)}</div></div>')
    return "".join(out)


def _legend(names, colors):
    return '<div class="small muted">' + " ".join(
        f'<span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:{c};margin:0 4px 0 10px"></span>{_e(n)}'
        for n, c in zip(names, colors)) + "</div>"


def _sev(s):
    s = str(s or "").lower()
    return f'<span class="sev" style="color:{SEVC.get(s, "#64748b")}">{_e(s)}</span>'


def _page(title, subtitle, org, body):
    gen = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{_e(title)} · {_e(org)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>{_CSS}{HEADER_CSS}</style></head><body>
{report_header(title, subtitle)}
<div class="muted small">{_e(org)} · generated {gen} · RAT Flea DevSec {__version__} · figures from stored scans of this organisation</div>
{body}
{report_footer()}</body></html>"""


# ─── executive overview ──────────────────────────────────────────────────────
def _leadership(s: dict) -> str:
    k, sev, sla = s.get("kpis") or {}, s.get("by_severity") or {}, s.get("sla") or {}
    score = k.get("posture_score")
    verdict = "good" if (score or 0) >= 75 else "in need of attention" if (score or 0) >= 50 else "at risk"
    crit_high = (sev.get("critical") or 0) + (sev.get("high") or 0)
    lead = (f"Security posture is <b>{verdict}</b> at <b>{_n(score)}/100</b>. There are <b>{_n(crit_high)}</b> critical and high "
            f"findings open across <b>{_n(k.get('repos'))}</b> repositories, of which <b>{_n(k.get('p0'))}</b> must be fixed today (P0). "
            f"<b>{sla.get('compliance_pct', 100)}%</b> of open findings are within their remediation target"
            f"{', and ' + _n(sla.get('breached')) + ' are overdue' if sla.get('breached') else ''}.")
    fw = s.get("frameworks") or []
    bu = sorted(((n if n != "—" else "Unassigned", {"P0": v.get("p0", 0), "P1": v.get("p1", 0),
                                                   "Other": max(0, v.get("open", 0) - v.get("p0", 0) - v.get("p1", 0))})
                 for n, v in (s.get("by_bu") or {}).items()), key=lambda r: -(r[1]["P0"] * 100 + r[1]["P1"]))[:10]
    trend = s.get("trend") or []
    first, last = (trend[0].get("open") if trend else None), (trend[-1].get("open") if trend else None)
    change = "" if first is None or last is None else (
        f"Open findings went from <b>{_n(first)}</b> to <b>{_n(last)}</b> over the last {len(trend)} days "
        f"({'+' if last >= first else ''}{_n(last - first)}).")
    intro = sum(d.get("introduced", 0) or 0 for d in trend)
    fixed = sum(d.get("fixed", 0) or 0 for d in trend)
    return f"""<h2 id="leadership">Leadership summary</h2><p class="lead">{lead}</p>
<div class="kpis">{_kpi(f"{_n(score)}<small>/100</small>", "Security posture", verdict)}
{_kpi(_n(crit_high), "Critical and high open", f"{_n(k.get('p0'))} P0 to fix today", SEVC['critical'])}
{_kpi(f"{sla.get('compliance_pct', 100)}%", "Within remediation SLA", f"{_n(sla.get('breached', 0))} overdue")}
{_kpi(f"{k.get('mttr_days')}d" if k.get("mttr_days") else "—", "Mean time to remediate", f"{_n(k.get('fixed_30d'))} fixed in 30 days")}
{_kpi('—' if s.get('gate_pass_rate') is None else f"{s['gate_pass_rate']}%", "Release gate pass rate", f"{_n(s.get('runs_30d', 0))} gated runs in 30 days")}
{_kpi(_n(k.get('supply_chain_open', 0)), "Supply-chain threats", f"{_n(k.get('malicious_open', 0))} known malicious releases")}
{_kpi(_n(k.get('cra_reportable', 0)), "EU CRA reportable", "actively exploited")}
{_kpi('—' if k.get('pqc_score') is None else f"{k['pqc_score']}%", "Post-quantum readiness")}</div>
<h3>Trend</h3><p>{change} {_n(intro)} findings were introduced and {_n(fixed)} were fixed in that period.</p>
<div class="cols"><div><h3>Compliance framework alignment</h3>
{_bars([(m.get('name'), {"gaps": m.get('gaps', 0), "observations": m.get('observations', 0), "clear": m.get('clear', 0),
                          "not assessed": m.get('not_tested', 0)}) for m in fw],
       ["gaps", "observations", "clear", "not assessed"], [SEVC['critical'], SEVC['medium'], "#05916a", "#cfd7e3"],
       lambda v: "controls")}{_legend(["Gap", "Observation", "No issues", "Not assessed"], [SEVC['critical'], SEVC['medium'], "#05916a", "#cfd7e3"])}</div>
<div><h3>Risk by business unit</h3>{_bars(bu, ["P0", "P1", "Other"], [SEVC['critical'], SEVC['high'], "#cfd7e3"], lambda v: "open")}
{_legend(["P0 (today)", "P1 (7 days)", "Other open"], [SEVC['critical'], SEVC['high'], "#cfd7e3"])}</div></div>"""


def _security(s: dict) -> str:
    k, sla = s.get("kpis") or {}, s.get("sla") or {}
    ssvc = k.get("ssvc") or {}
    aging = [(a.get("bucket"), {x: a.get(x, 0) for x in SEVS}) for a in s.get("aging") or []]
    pri = [(f"{p} · {({'P0': 2, 'P1': 7, 'P2': 30, 'P3': 90}).get(p, '?')} days", {"within": v.get("open", 0) - v.get("breached", 0),
                                                                              "breached": v.get("breached", 0)})
           for p, v in (sla.get("by_priority") or {}).items()]
    cves = s.get("top_cves") or []
    cve_rows = "".join(
        f"<tr><td class=small><a href=\"{_e(c.get('url'))}\">{_e(c.get('id'))}</a></td><td class=small>{_e(c.get('package'))}</td>"
        f"<td>{_sev(c.get('severity'))}</td><td>{_e(c.get('cvss') if c.get('cvss') is not None else '—')}</td>"
        f"<td>{_pct(c.get('epss'))}</td>"
        f"<td>{'KEV' if c.get('kev') else 'no'}</td><td>{_n(c.get('repos'))}</td></tr>" for c in cves[:25])
    risks = s.get("top_risks") or []
    risk_rows = "".join(
        f"<tr><td>{_e(f.get('priority'))}</td><td>{_sev(f.get('severity'))}</td><td>{_e(f.get('title'))}"
        f"<div class='muted small'>{_e(f.get('rule_id') or f.get('cve') or '')}</div></td><td class=small>{_e(f.get('repo'))}</td>"
        f"<td class=small>{_e(f.get('engine'))}</td><td>{_e(f.get('mrs'))}</td></tr>" for f in risks[:25])
    eng = sorted((s.get("by_engine") or {}).items(), key=lambda x: -x[1])
    f = s.get("funnel") or {}
    return f"""<h2 id="security">Security engineering</h2>
<div class="kpis">{_kpi(_n(s.get('kev_open', 0)), "Known exploited (CISA KEV)", "exploited in the wild", SEVC['critical'])}
{_kpi(_n(s.get('epss_high', 0)), "High exploit likelihood", "EPSS ≥ 10% in 30 days", SEVC['high'])}
{_kpi(_n(s.get('reachable_open', 0)), "Reachable from code", "imported by first-party code")}
{_kpi(_n(s.get('secrets_open', 0)), "Secrets exposed", "revoke and rotate")}
{_kpi(_n(sla.get('breached', 0)), "SLA breaches", "past their remediation target", SEVC['critical'])}</div>
<div class="cols"><div><h3>CISA SSVC decisions</h3>{_bars([(f"{d} · {sub}", {"n": ssvc.get(d, 0)}) for d, sub in
    (("Act", "remediate immediately"), ("Attend", "sooner than standard"), ("Track*", "watch closely"), ("Track", "standard timeline"))],
    ["n"], ["#6d4ed8"])}</div>
<div><h3>From alerts to action</h3>{_bars([("Raw scanner results", {"n": f.get('raw_alerts', 0)}), ("After de-duplication", {"n": f.get('deduplicated', 0)}),
    ("Open", {"n": f.get('open', 0)}), ("Reachable or exposed", {"n": f.get('reachable_or_exposed', 0)}), ("P0 + P1 (do now)", {"n": f.get('p0_p1', 0)})],
    ["n"], ["#2b5cf0"])}</div></div>
<div class="cols"><div><h3>Open findings by age and severity</h3>{_bars(aging, SEVS, [SEVC[x] for x in SEVS])}{_legend(SEVS, [SEVC[x] for x in SEVS])}</div>
<div><h3>Remediation SLA by priority</h3>{_bars(pri, ["within", "breached"], ["#05916a", SEVC['critical']])}{_legend(["Within target", "Breached"], ["#05916a", SEVC['critical']])}
<h3>Open by engine</h3>{_bars([(e, {"n": v}) for e, v in eng], ["n"], ["#2b5cf0"])}</div></div>
<h3>Most important vulnerabilities</h3>{'<table><colgroup><col style="width:17%"><col style="width:25%"><col style="width:10%"><col style="width:8%"><col style="width:9%"><col style="width:10%"><col></colgroup><tr><th>CVE / advisory</th><th>Package</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>Exploited</th><th>Repos</th></tr>' + cve_rows + '</table>' if cve_rows else '<p class="muted small">No known vulnerabilities in open findings.</p>'}
<h3>Top risks right now</h3>{'<table><colgroup><col style="width:7%"><col style="width:10%"><col><col style="width:18%"><col style="width:10%"><col style="width:7%"></colgroup><tr><th>Priority</th><th>Severity</th><th>Finding</th><th>Repository</th><th>Engine</th><th>Risk</th></tr>' + risk_rows + '</table>' if risk_rows else '<p class="muted small">No open findings.</p>'}"""


def _devops(s: dict) -> str:
    k = s.get("kpis") or {}
    gates = s.get("gates_30d") or []
    blocked = sum(d.get("block", 0) or 0 for d in gates)
    ups = s.get("upgrades") or []
    up_rows = "".join(f"<tr><td class=small><b>{_e(u.get('package'))}</b></td><td class=small>{_e(u.get('from') or '')} → {_e(u.get('to'))}</td>"
                      f"<td>{_n(u.get('closes'))}</td><td>{_n(u.get('repos'))}</td></tr>" for u in ups[:20])
    blocks = "".join(f"<tr><td><b>{_e(b.get('repo'))}</b></td><td class=small>{_e(b.get('branch') or '')}{' @ ' + _e(b.get('commit')) if b.get('commit') else ''}</td>"
                     f"<td>{_n(b.get('blocking'))} blocking</td><td class=small>{_e(b.get('at') or '')}</td></tr>" for b in (s.get("recent_blocks") or [])[:15])
    repos = "".join(f"<tr><td><b>{_e(r.get('repo'))}</b><div class='muted small'>{_e(r.get('business_unit') or '')}</div></td><td>{_e(r.get('gate') or '—')}</td>"
                    f"<td>{_n(r.get('p0'))}</td><td>{_n(r.get('p1'))}</td><td>{_n(r.get('critical'))} / {_n(r.get('high'))} / {_n(r.get('medium'))} / {_n(r.get('low'))}</td>"
                    f"<td>{_n(r.get('open'))}</td><td class=small>{_e(r.get('last_scan') or '—')}</td></tr>" for r in (s.get("by_repo") or [])[:60])
    weeks = [(d.get("day") or d.get("date") or "", {"pass": d.get("pass", 0), "warn": d.get("warn", 0), "block": d.get("block", 0)}) for d in gates][-14:]
    return f"""<h2 id="devops">DevOps</h2>
<div class="kpis">{_kpi(_n(s.get('runs_30d', 0)), "Gated pipeline runs", "last 30 days")}
{_kpi('—' if s.get('gate_pass_rate') is None else f"{s['gate_pass_rate']}%", "Gate pass rate", "pass or warn", "#05916a")}
{_kpi(_n(blocked), "Runs blocked", "stopped before release", SEVC['critical'])}
{_kpi(_n(k.get('p0')), "P0 — fix today", f"{_n(k.get('p1'))} P1 this week", SEVC['high'])}
{_kpi(_n(sum(u.get('closes', 0) or 0 for u in ups)), "Fixable by upgrade", f"{len(ups)} package upgrades")}</div>
<div class="cols"><div><h3>Release gate decisions (last 14 days with runs)</h3>{_bars(weeks, ["pass", "warn", "block"], ["#05916a", SEVC['medium'], SEVC['critical']])}
{_legend(["Pass", "Warn", "Block"], ["#05916a", SEVC['medium'], SEVC['critical']])}</div>
<div><h3>Upgrade plan</h3>{'<table><tr><th>Package</th><th>Upgrade</th><th>Closes</th><th>Repos</th></tr>' + up_rows + '</table>' if up_rows else '<p class="muted small">No upgrade closes an open finding.</p>'}</div></div>
<h3>Latest blocked runs</h3>{'<table><tr><th>Repository</th><th>Branch / commit</th><th>Blocking</th><th>When</th></tr>' + blocks + '</table>' if blocks else '<p class="muted small">No blocked runs.</p>'}
<h3>Repositories by risk</h3>{'<table><colgroup><col style="width:24%"><col style="width:9%"><col style="width:6%"><col style="width:6%"><col style="width:22%"><col style="width:7%"><col></colgroup><tr><th>Repository</th><th>Last gate</th><th>P0</th><th>P1</th><th>Critical / high / medium / low</th><th>Open</th><th>Last scan</th></tr>' + repos + '</table>' if repos else '<p class="muted small">No repositories scanned yet.</p>'}"""


def executive_html(s: dict, audience: str, org: str) -> str:
    parts = {"leadership": _leadership, "security": _security, "devops": _devops}
    chosen = list(parts) if audience == "all" else [audience]
    toc = "" if len(chosen) == 1 else '<p class="toc noprint small">' + "".join(
        f'<a href="#{a}">{AUDIENCES[a]}</a>' for a in chosen) + "</p>"
    title = "Executive security report" if audience == "all" else f"Executive security report — {AUDIENCES[audience]}"
    k = s.get("kpis") or {}
    sub = f"{_n(k.get('open_findings'))} open findings · {_n(k.get('repos'))} repositories"
    return _page(title, sub, org, toc + "".join(parts[a](s) for a in chosen))


def executive_csv(s: dict) -> str:
    k, sla, sev = s.get("kpis") or {}, s.get("sla") or {}, s.get("by_severity") or {}
    rows = [("section", "metric", "value"),
            ("leadership", "posture_score", k.get("posture_score")), ("leadership", "open_findings", k.get("open_findings")),
            ("leadership", "repositories", k.get("repos")), ("leadership", "p0", k.get("p0")), ("leadership", "p1", k.get("p1")),
            ("leadership", "sla_compliance_pct", sla.get("compliance_pct")), ("leadership", "sla_breached", sla.get("breached")),
            ("leadership", "mttr_days", k.get("mttr_days")), ("leadership", "fixed_30d", k.get("fixed_30d")),
            ("leadership", "gate_pass_rate_pct", s.get("gate_pass_rate")), ("leadership", "supply_chain_open", k.get("supply_chain_open")),
            ("security", "kev_open", s.get("kev_open")), ("security", "epss_high", s.get("epss_high")),
            ("security", "reachable_open", s.get("reachable_open")), ("security", "secrets_open", s.get("secrets_open")),
            ("devops", "gated_runs_30d", s.get("runs_30d")),
            ("devops", "runs_blocked_30d", sum(d.get("block", 0) or 0 for d in s.get("gates_30d") or []))]
    rows += [("severity", x, sev.get(x, 0)) for x in SEVS]
    rows += [("engine", e, v) for e, v in (s.get("by_engine") or {}).items()]
    rows += [("framework_gaps", m.get("name"), m.get("gaps")) for m in s.get("frameworks") or []]
    rows += [("repository_open", r.get("repo"), r.get("open")) for r in s.get("by_repo") or []]
    return _csv(rows)


# ─── compliance ──────────────────────────────────────────────────────────────
STATUS = {"pass": "Pass", "at_risk": "At risk", "fail": "Fail"}


def compliance_html(rows: list[dict], evidence: dict, org: str, framework: str | None = None) -> str:
    """rows: the /api/compliance controls; evidence: {(framework, control): [top related open findings]}."""
    rows = [r for r in rows if not framework or r.get("framework") == framework]
    by_fw = {}
    for r in rows:
        by_fw.setdefault(r["framework"], []).append(r)
    summary = "".join(
        f"<tr><td><b>{_e(fw)}</b></td><td>{sum(1 for c in cs if c['status'] == 'pass')} / {len(cs)}</td>"
        f"<td class=at_risk>{sum(1 for c in cs if c['status'] == 'at_risk')}</td><td class=fail>{sum(1 for c in cs if c['status'] == 'fail')}</td>"
        f"<td>{_n(sum(c.get('blocking', 0) for c in cs))}</td></tr>" for fw, cs in by_fw.items())
    sections = []
    for fw, cs in by_fw.items():
        items = []
        for c in cs:
            ev = evidence.get((fw, c["control"])) or []
            ev_rows = "".join(f"<tr><td>{_e(f.get('priority'))}</td><td>{_sev(f.get('severity'))}</td><td>{_e(f.get('title'))}</td>"
                              f"<td class=small>{_e(f.get('repo'))}</td><td class=small>{_e(f.get('engine'))}</td></tr>" for f in ev)
            items.append(f"""<h3>{_e(c['control'])} — {_e(c['name'])} <span class="{_e(c['status'])}">· {STATUS.get(c['status'], c['status'])}</span></h3>
<div class="small">{_n(c.get('open'))} related open findings, {_n(c.get('blocking'))} of them P0/P1.</div>
{'<table><colgroup><col style="width:8%"><col style="width:10%"><col><col style="width:20%"><col style="width:11%"></colgroup><tr><th>Priority</th><th>Severity</th><th>Evidence: open finding</th><th>Repository</th><th>Engine</th></tr>' + ev_rows + '</table>' if ev_rows else '<p class="muted small">No open findings relate to this control.</p>'}
{f'<div class="muted small">Showing the {len(ev)} highest-risk of {_n(c.get("open"))} related findings.</div>' if ev and len(ev) < (c.get('open') or 0) else ''}""")
        sections.append(f'<h2 id="{_e(fw)}">{_e(fw)}</h2>' + "".join(items))
    body = f"""<p class="lead">Each control is evaluated continuously from the open findings of the scanning engines it relates to.
<b>Pass</b>: no P0/P1 findings and fewer than ten related findings. <b>At risk</b>: fewer than five P0/P1 findings. <b>Fail</b>: five or more.
This is technical evidence for an assessment, not a certification.</p>
<h2>Summary by framework</h2><table><tr><th>Framework</th><th>Controls passing</th><th>At risk</th><th>Failing</th><th>P0/P1 findings</th></tr>{summary}</table>
{''.join(sections)}"""
    title = "Compliance evidence report" + (f" — {framework}" if framework else "")
    return _page(title, f"{len(rows)} controls across {len(by_fw)} frameworks", org, body)


def compliance_csv(rows: list[dict], framework: str | None = None) -> str:
    out = [("framework", "control", "requirement", "status", "open_related", "p0_p1")]
    out += [(r["framework"], r["control"], r["name"], r["status"], r.get("open"), r.get("blocking"))
            for r in rows if not framework or r.get("framework") == framework]
    return _csv(out)


def _csv(rows) -> str:
    q = lambda v: '"' + str("" if v is None else v).replace('"', '""') + '"'  # noqa: E731
    return "\r\n".join(",".join(q(x) for x in r) for r in rows)

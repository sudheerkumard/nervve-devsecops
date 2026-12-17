# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Excel workbook for an SBOM analysis (one project or several): the report a security team can hand on.

Tabs: Executive Dashboard, Assessment, Repos Summary, All Original Component Records, Unique Component Versions,
Repository-Component Mapping, Component-Vuln Correlation, Input Inventory, then the detail tabs (Vulnerabilities,
Licences, End of Life, Coverage Gaps). Every number is computed from the analysis record and written as a value, so the
workbook reads the same in Excel, LibreOffice, Google Sheets and a phone preview. It is a snapshot: re-run the analysis
for current data.
"""
import io
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import sbom_coverage

SEV = ["critical", "high", "medium", "low"]
SEV_FILL = {"critical": "B71C1C", "high": "E65100", "medium": "F9A825", "low": "1565C0"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
NAVY, PALE, GREY = "1F3A5F", "EAF0F7", "F4F6F8"
MAX_REPO_COLUMNS = 25


class WorkbookUnavailable(RuntimeError):
    pass


def _openpyxl():
    try:
        import openpyxl
        return openpyxl
    except ImportError as e:  # pragma: no cover - optional dependency
        raise WorkbookUnavailable("Excel reports need the 'openpyxl' package: pip install openpyxl") from e


def _sev(v) -> str:
    s = str(v.get("severity") or "medium").lower()
    return s if s in RANK else "medium"


def _projects(rec: dict) -> list[dict]:
    return rec.get("source_projects") or [rec]


def _rating(sev: Counter, kev: int, unmatched: int) -> str:
    if sev["critical"] or kev:
        return "Critical"
    if sev["high"]:
        return "High"
    if sev["medium"]:
        return "Medium"
    if sev["low"] or unmatched:
        return "Review"
    return "Low"


def _vkey(v) -> tuple:
    return (str(v.get("package") or "").lower(), str(v.get("version") or ""))


def _cve(v) -> str:
    return str(v.get("cve") or v.get("rule_id") or v.get("title") or "")


def _fix(v) -> str:
    return str(v.get("fixed_version") or "")


def _status_rank(s: str) -> int:
    return {"scanned": 0, "learned": 1, "container": 2, "first-party": 3, "unversioned": 4, "unidentified": 5}.get(s, 6)


def _legacy_inventory(p: dict) -> list[dict]:
    """Projects stored before the coverage inventory existed: rebuild it from the stored CycloneDX components."""
    out = []
    for c in (p.get("sbom") or {}).get("components") or []:
        purl = str(c.get("purl") or "")
        lic = ""
        for e in c.get("licenses") or []:
            lic = (e.get("license") or {}).get("id") or (e.get("license") or {}).get("name") or e.get("expression") or ""
            if lic:
                break
        out.append({"sbom_file": next((x.get("value") for x in c.get("properties") or [] if x.get("name") == "myelin:manifest"), "") or "",
                    "name": str(c.get("name") or ""), "group": "", "version": str(c.get("version") or ""), "type": str(c.get("type") or ""),
                    "purl": purl, "cpe": "", "bom_ref": str(c.get("bom-ref") or ""), "licence": lic,
                    "ecosystem": purl[4:].split("/", 1)[0] if purl.startswith("pkg:") else "",
                    "status": "scanned", "reason": "Stored before the coverage inventory existed; re-upload the SBOM to see every component's status.",
                    "next_step": "", "identified_by": ""})
    return out


def collect(rec: dict) -> dict:
    """Everything the tabs need, derived once."""
    projects = _projects(rec)
    names = [p.get("name") or "?" for p in projects]
    inventory, vulns, lic_by, eol_rows, files = [], [], {}, [], []
    per = {}
    for p in projects:
        pn = p.get("name") or "?"
        inv = [{**r, "project": pn} for r in (p.get("inventory") or _legacy_inventory(p))]
        inventory += inv
        pv = [{**v, "project": pn} for v in p.get("vulnerabilities") or []]
        vulns += pv
        for r in p.get("licences") or []:
            lic_by.setdefault((str(r.get("package") or "").lower(), str(r.get("version") or "")), r)
        eol_rows += [{**e, "project": pn} for e in p.get("end_of_life") or []]
        files += [{**f, "project": pn} for f in p.get("files") or []]
        sev = Counter(_sev(v) for v in pv)
        kev = sum(1 for v in pv if v.get("kev"))
        cov = sbom_coverage.summary(inv)
        dec = (p.get("summary") or {}).get("licence_decisions") or {}
        per[pn] = {"files": len(p.get("files") or []), "original": len(inv), "sev": sev, "kev": kev, "cov": cov,
                   "deny": dec.get("deny", 0), "review": dec.get("review", 0),
                   "eol": len(p.get("end_of_life") or []), "vulns": len(pv),
                   "unique": len({(r["ecosystem"], r["name"].lower(), r["version"]) for r in inv}),
                   "rating": _rating(sev, kev, cov["needs_attention"])}
    uniq = {}
    for r in inventory:
        k = (r["ecosystem"], r["name"].lower(), r["version"])
        u = uniq.get(k)
        if u is None:
            uniq[k] = {**r, "occurrences": 1, "projects": [r["project"]], "files": {r["sbom_file"]}}
        else:
            u["occurrences"] += 1
            if r["project"] not in u["projects"]:
                u["projects"].append(r["project"])
            u["files"].add(r["sbom_file"])
            if _status_rank(r["status"]) < _status_rank(u["status"]):
                u["status"], u["reason"], u["next_step"] = r["status"], r["reason"], r["next_step"]
            u["licence"] = u["licence"] or r["licence"]
    by_vuln = defaultdict(list)
    for v in vulns:
        by_vuln[_vkey(v)].append(v)
    sev_all = Counter(_sev(v) for v in vulns)
    return {"rec": rec, "projects": projects, "names": names, "inventory": inventory, "vulns": vulns, "lic": lic_by,
            "eol": eol_rows, "files": files, "per": per, "uniq": list(uniq.values()), "by_vuln": by_vuln,
            "sev": sev_all, "kev": sum(1 for v in vulns if v.get("kev")),
            "cov": sbom_coverage.summary(inventory)}


def _top_vulnerable(d: dict, n=10):
    c = defaultdict(lambda: {"n": 0, "sev": 0})
    for v in d["vulns"]:
        k = (v.get("package"), v.get("version"))
        seen = c[k].setdefault("ids", set())
        if _cve(v) not in seen:
            seen.add(_cve(v))
            c[k]["n"] += 1
        c[k]["sev"] = max(c[k]["sev"], RANK[_sev(v)])
    ranked = sorted(c.items(), key=lambda kv: (-kv[1]["sev"], -kv[1]["n"], str(kv[0])))
    return [(f"{k[0]} {k[1]}", x["n"]) for k, x in ranked[:n]]


def _priority_actions(d: dict, n=10):
    best = {}
    for v in d["vulns"]:
        k = (v.get("package"), v.get("version"))
        score = (RANK[_sev(v)], 1 if v.get("kev") else 0, float(v.get("epss") or 0))
        if k not in best or score > best[k][0]:
            best[k] = (score, v)
    rows = []
    for k, (score, v) in sorted(best.items(), key=lambda kv: kv[1][0], reverse=True)[:n]:
        repos = sorted({x["project"] for x in d["by_vuln"].get(_vkey(v), [])})
        fix = _fix(v)
        rows.append(f"{_sev(v).capitalize()}{' (actively exploited)' if v.get('kev') else ''}: "
                    f"{'upgrade' if fix else 'review'} {v.get('package')} {v.get('version')}"
                    f"{' to ' + fix + ' or later' if fix else ' (no fixed version published)'}; in {len(repos)} "
                    f"repositor{'y' if len(repos) == 1 else 'ies'}: {', '.join(repos[:4])}{'...' if len(repos) > 4 else ''}.")
    return rows


def build(rec: dict, organisation: str = "", title: str = "SBOM and Vulnerability Assessment", findings: list | None = None) -> bytes:
    openpyxl = _openpyxl()
    from openpyxl.chart import BarChart, Reference
    from openpyxl.chart.series import DataPoint  # noqa: F401
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    d = collect(rec)
    wb = openpyxl.Workbook()
    F = "Arial"
    thin = Side(style="thin", color="D0D7DE")
    box = Border(left=thin, right=thin, top=thin, bottom=thin)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def put(ws, r, c, v, bold=False, color=None, fill=None, size=10, wrap=False, align=None, border=False, fmt=None):
        cell = ws.cell(row=r, column=c)
        if isinstance(v, str):
            cell.value = v
            if v[:1] in ("=", "+", "-", "@"):
                cell.data_type = "s"             # a component name that starts with '=' must stay text
        elif isinstance(v, (set, tuple)):
            cell.value = "; ".join(sorted(map(str, v)))
        else:
            cell.value = v
        cell.font = Font(name=F, size=size, bold=bold, color=color)
        if fill:
            cell.fill = PatternFill("solid", fgColor=fill)
        cell.alignment = Alignment(wrap_text=wrap, vertical="top" if wrap else "center", horizontal=align)
        if border:
            cell.border = box
        if fmt:
            cell.number_format = fmt
        return cell

    def table(ws, headers, rows, start=1, widths=None, sev_col=None, freeze=True, filt=True):
        for j, h in enumerate(headers, 1):
            put(ws, start, j, h, bold=True, color="FFFFFF", fill=NAVY, wrap=True, border=True)
        ws.row_dimensions[start].height = 30
        for i, row in enumerate(rows, start + 1):
            for j, v in enumerate(row, 1):
                c = put(ws, i, j, v, border=True, wrap=False)
                if sev_col is not None and j - 1 == sev_col and str(v).lower() in SEV_FILL:
                    c.fill = PatternFill("solid", fgColor=SEV_FILL[str(v).lower()])
                    c.font = Font(name=F, size=10, bold=True, color="FFFFFF" if str(v).lower() != "medium" else "000000")
        n = len(headers)
        for j in range(1, n + 1):
            w = (widths or {}).get(j)
            if not w:
                longest = max([len(str(h)) for h in [headers[j - 1]]] +
                              [len(str(r[j - 1])) for r in rows[:300] if j - 1 < len(r)] or [10])
                w = min(max(12, longest + 2), 60)
            ws.column_dimensions[get_column_letter(j)].width = w
        if freeze:
            ws.freeze_panes = ws.cell(row=start + 1, column=1)
        if filt and rows:
            ws.auto_filter.ref = f"A{start}:{get_column_letter(n)}{start + len(rows)}"

    def heading(ws, text, sub=None, cols=8):
        put(ws, 1, 1, text, bold=True, size=16, color=NAVY)
        if sub:
            put(ws, 2, 1, sub, color="5A6772", size=9)
        ws.sheet_view.showGridLines = False

    cov, sev = d["cov"], d["sev"]
    n_repo = len(d["projects"])
    scan_pct = cov["scanned_pct"]
    overall = _rating(sev, d["kev"], cov["needs_attention"])
    sources = sorted({s for p in d["projects"] for s in (p.get("intelligence") or {}).get("sources") or []})
    errors = sorted({s for p in d["projects"] for s in (p.get("intelligence") or {}).get("errors") or []})
    offline = any((p.get("intelligence") or {}).get("offline") for p in d["projects"])

    # ------------------------------------------------------------------ Executive Dashboard
    ws = wb.active
    ws.title = "Executive Dashboard"
    heading(ws, title, f"{organisation + ' | ' if organisation else ''}{rec.get('name') or ''} | generated {now} | snapshot of one analysis")
    tiles = [("Repositories / projects", n_repo, NAVY), ("SBOM files analysed", len(d["files"]), NAVY),
             ("Original component records", len(d["inventory"]), NAVY), ("Unique component versions", len(d["uniq"]), NAVY),
             ("Vulnerabilities", len(d["vulns"]), SEV_FILL["high"]), ("Critical", sev["critical"], SEV_FILL["critical"]),
             ("High", sev["high"], SEV_FILL["high"]), ("Actively exploited (KEV)", d["kev"], SEV_FILL["critical"]),
             ("Scanned coverage %", scan_pct, "2E7D32" if scan_pct >= 90 else "E65100"),
             ("Not matched (needs a step)", cov["needs_attention"], "E65100" if cov["needs_attention"] else "2E7D32"),
             ("Licences denied / to review", f"{sum(p['deny'] for p in d['per'].values())} / {sum(p['review'] for p in d['per'].values())}", NAVY),
             ("End-of-life findings", len(d["eol"]), NAVY)]
    for i, (label, value, colour) in enumerate(tiles):
        r0, c0 = 4 + (i // 4) * 4, 1 + (i % 4) * 3
        ws.merge_cells(start_row=r0, start_column=c0, end_row=r0 + 1, end_column=c0 + 1)
        ws.merge_cells(start_row=r0 + 2, start_column=c0, end_row=r0 + 2, end_column=c0 + 1)
        put(ws, r0, c0, value, bold=True, size=24, color="FFFFFF", fill=colour, align="center")
        ws.cell(row=r0, column=c0 + 1).fill = PatternFill("solid", fgColor=colour)
        put(ws, r0 + 2, c0, label, size=9, color="5A6772", fill=GREY, align="center")
    for c in range(1, 13):
        ws.column_dimensions[get_column_letter(c)].width = 13
    put(ws, 17, 1, "Overall rating", bold=True, size=12, color=NAVY)
    put(ws, 17, 3, overall, bold=True, size=12, color="FFFFFF",
        fill={"Critical": SEV_FILL["critical"], "High": SEV_FILL["high"], "Medium": SEV_FILL["medium"],
              "Review": SEV_FILL["low"], "Low": "2E7D32"}[overall], align="center")
    ws.merge_cells("D17:L17")
    put(ws, 17, 4, f"{len(d['vulns'])} vulnerabilities in {len(d['uniq'])} unique component versions across {n_repo} "
                   f"repositor{'y' if n_repo == 1 else 'ies'}; {scan_pct}% of components were matched against advisory data.", wrap=True, size=10)
    ws.row_dimensions[17].height = 30
    # chart data (kept visible: it is the figures behind the charts)
    base = 57
    put(ws, base - 1, 1, "Chart data", bold=True, color=NAVY)
    put(ws, base, 1, "Severity", bold=True, fill=PALE)
    put(ws, base, 2, "Count", bold=True, fill=PALE)
    for i, s in enumerate(SEV, 1):
        put(ws, base + i, 1, s.capitalize())
        put(ws, base + i, 2, sev[s])
    put(ws, base, 4, "Coverage status", bold=True, fill=PALE)
    put(ws, base, 5, "Components", bold=True, fill=PALE)
    stat = sorted(cov["by_status"].items(), key=lambda kv: _status_rank(kv[0]))
    for i, (k, v) in enumerate(stat, 1):
        put(ws, base + i, 4, k)
        put(ws, base + i, 5, v)
    top = _top_vulnerable(d)
    put(ws, base, 7, "Most vulnerable components", bold=True, fill=PALE)
    put(ws, base, 9, "Vulnerabilities", bold=True, fill=PALE)
    for i, (k, v) in enumerate(top, 1):
        put(ws, base + i, 7, k)
        put(ws, base + i, 9, v)
    ranked_repos = sorted(d["per"].items(), key=lambda kv: -(kv[1]["vulns"]))[:15]
    rb = base + 14
    put(ws, rb, 1, "Repository", bold=True, fill=PALE)
    for j, s in enumerate(SEV, 2):
        put(ws, rb, j, s.capitalize(), bold=True, fill=PALE)
    for i, (k, v) in enumerate(ranked_repos, 1):
        put(ws, rb + i, 1, k)
        for j, s in enumerate(SEV, 2):
            put(ws, rb + i, j, v["sev"][s])

    def chart(kind_stacked, title_, cats, data_cols, anchor, w=15, h=7.5, colors=None, horizontal=False):
        ch = BarChart()
        ch.type = "bar" if horizontal else "col"
        ch.title = title_
        if kind_stacked:
            ch.grouping, ch.overlap = "stacked", 100
        for k, col in enumerate(data_cols):
            ch.add_data(col, titles_from_data=True)
        ch.set_categories(cats)
        for k, s in enumerate(ch.series):
            if colors:
                s.graphicalProperties.solidFill = colors[k % len(colors)]
        ch.width, ch.height = w, h
        ch.legend = ch.legend if kind_stacked or len(data_cols) > 1 else None
        ws.add_chart(ch, anchor)

    chart(False, "Vulnerabilities by severity", Reference(ws, min_col=1, min_row=base + 1, max_row=base + 4),
          [Reference(ws, min_col=2, min_row=base, max_row=base + 4)], "A19", 12, 7, colors=["4A6FA5"])
    if stat:
        chart(False, "Component coverage by status", Reference(ws, min_col=4, min_row=base + 1, max_row=base + len(stat)),
              [Reference(ws, min_col=5, min_row=base, max_row=base + len(stat))], "G19", 12, 7, colors=["2E7D32"])
    if top:
        chart(False, "Most vulnerable components", Reference(ws, min_col=7, min_row=base + 1, max_row=base + len(top)),
              [Reference(ws, min_col=9, min_row=base, max_row=base + len(top))], "A34", 12, 9, colors=["E65100"], horizontal=True)
    if ranked_repos:
        chart(True, "Vulnerabilities by repository", Reference(ws, min_col=1, min_row=rb + 1, max_row=rb + len(ranked_repos)),
              [Reference(ws, min_col=j, min_row=rb, max_row=rb + len(ranked_repos)) for j in range(2, 6)], "G34", 12, 9,
              colors=[SEV_FILL[s] for s in SEV], horizontal=True)

    # ------------------------------------------------------------------ Assessment
    wa = wb.create_sheet("Assessment")
    heading(wa, "Assessment", "What was assessed, how, what was found, what to do first and what this report cannot tell you.")
    lines = [
        ("Overall rating", f"{overall}. " + ("Actively exploited or critical vulnerabilities are present: fix these first." if overall == "Critical"
                                              else "High-severity vulnerabilities are present." if overall == "High"
                                              else "Medium-severity vulnerabilities are present." if overall == "Medium"
                                              else "No vulnerabilities above low severity were matched, but components remain unmatched or low findings need a look."
                                              if overall == "Review" else "No vulnerabilities were matched in the components that could be identified.")),
        ("Scope", f"{n_repo} repositor{'y' if n_repo == 1 else 'ies'}, {len(d['files'])} SBOM file(s), {len(d['inventory'])} original component "
                  f"records, {len(d['uniq'])} unique component versions, ecosystems: {', '.join(sorted({r['ecosystem'] for r in d['inventory'] if r['ecosystem']})) or 'none'}."),
        ("Method", "Each component is read from the SBOM exactly as written, then matched against vulnerability, licence and end-of-life data by "
                   "package URL (language packages), distribution advisories (operating-system packages) and CPE (firmware and native components). "
                   "Components with no package URL are identified from earlier scans when the same name was seen with one ecosystem at least twice."),
        ("Data sources", ", ".join(sources) if sources else "None recorded." if not offline else "Offline advisory pack (air-gapped mode)."),
        ("Mode", "Offline (air-gapped): only the bundled advisory pack was used, so coverage is narrower than an online run." if offline
         else "Online: public advisory databases were queried."),
        ("Coverage", f"{cov['total']} components listed; {cov['scanned']} matched ({scan_pct}%). " +
                     ", ".join(f"{v} {k}" for k, v in sorted(cov["by_status"].items(), key=lambda kv: _status_rank(kv[0]))) + ". "
                     "The Coverage Gaps tab says what to do for each component that was not matched."),
        ("Vulnerabilities", f"{len(d['vulns'])} total: " + ", ".join(f"{sev[s]} {s}" for s in SEV) + f". {d['kev']} on the CISA Known Exploited Vulnerabilities list. "
                            f"{sum(1 for v in d['vulns'] if v.get('fixed_version'))} have a fixed version."),
        ("Licences", f"{sum(p['deny'] for p in d['per'].values())} denied and {sum(p['review'] for p in d['per'].values())} to review under the licence policy applied. "
                     "This is a policy check, not legal advice."),
        ("End of life", f"{len(d['eol'])} end-of-life finding(s) (runtimes, frameworks, libraries and container image tags)."),
    ]
    r = 4
    for k, v in lines:
        put(wa, r, 1, k, bold=True, fill=PALE, border=True, wrap=True)
        put(wa, r, 2, v, wrap=True, border=True)
        wa.row_dimensions[r].height = max(30, 15 * (len(v) // 120 + 1))
        r += 1
    r += 1
    put(wa, r, 1, "Do these first", bold=True, size=12, color=NAVY)
    r += 1
    for i, a in enumerate(_priority_actions(d) or ["No vulnerabilities to act on."], 1):
        put(wa, r, 1, f"{i}", align="center", border=True, fill=PALE)
        put(wa, r, 2, a, wrap=True, border=True)
        wa.row_dimensions[r].height = 30
        r += 1
    r += 1
    put(wa, r, 1, "Limits of this report", bold=True, size=12, color=NAVY)
    r += 1
    limits = [
        "Matching depends on the package URL, name and version written in the SBOM. A wrong or missing version gives wrong or missing results.",
        "Container images are listed and checked for end of life from their tag. Vulnerabilities inside an image need an image scan.",
        "First-party projects are listed but not matched against public vulnerability data; their own code is covered by the code scan.",
        "Reachability is shown only where a code scan of the repository supplied it. Without it, a vulnerable component may or may not be used.",
        "Advisory data changes daily. This workbook is a snapshot taken at the time shown above.",
    ] + ([f"Some data sources could not be reached: {'; '.join(errors[:5])}."] if errors else [])
    for t in limits:
        put(wa, r, 1, "•", align="center", border=True)
        put(wa, r, 2, t, wrap=True, border=True)
        wa.row_dimensions[r].height = 30
        r += 1
    r += 1
    put(wa, r, 1, "Tabs", bold=True, size=12, color=NAVY)
    r += 1
    for k, v in [("Repos Summary", "One row per repository: size, findings and rating."),
                 ("All Original Component Records", "Every component exactly as listed in each SBOM, duplicates included."),
                 ("Unique Component Versions", "Each component version once, with where it is used and what was found."),
                 ("Repository-Component Mapping", "Which repository uses which component version."),
                 ("Component-Vuln Correlation", "Each vulnerability against the repositories it affects."),
                 ("Input Inventory", "The files that were analysed and what was read from each."),
                 ("Vulnerabilities, Licences, End of Life, Coverage Gaps", "The detail behind the summary.")]:
        put(wa, r, 1, k, bold=True, border=True, wrap=True)
        put(wa, r, 2, v, border=True, wrap=True)
        r += 1
    wa.column_dimensions["A"].width = 34
    wa.column_dimensions["B"].width = 120

    # ------------------------------------------------------------------ Repos Summary
    wr = wb.create_sheet("Repos Summary")
    heading(wr, "Repos Summary", "One row per repository or SBOM project.")
    rows = [[pn, p["rating"], p["files"], p["original"], p["unique"], p["cov"]["scanned"], p["cov"]["scanned_pct"],
             p["cov"]["needs_attention"], p["vulns"], p["sev"]["critical"], p["sev"]["high"], p["sev"]["medium"], p["sev"]["low"],
             p["kev"], p["deny"], p["review"], p["eol"]] for pn, p in d["per"].items()]
    rows.sort(key=lambda x: (["Critical", "High", "Medium", "Review", "Low"].index(x[1]), -x[8]))
    table(wr, ["Repository", "Rating", "SBOM files", "Original records", "Unique versions", "Matched", "Matched %", "Not matched",
               "Vulnerabilities", "Critical", "High", "Medium", "Low", "KEV", "Licences denied", "Licences to review", "End-of-life"],
          rows, start=4, widths={1: 40})
    if rows:
        put(wr, 5 + len(rows), 1, "Total", bold=True, fill=PALE, border=True)
        for j in (3, 4, 9, 10, 11, 12, 13, 14, 15, 16, 17):
            put(wr, 5 + len(rows), j, sum(x[j - 1] for x in rows), bold=True, fill=PALE, border=True)

    # ------------------------------------------------------------------ All Original Component Records
    wo = wb.create_sheet("All Original Component Records")
    heading(wo, "All Original Component Records", "Every component as written in each SBOM file. Nothing removed, nothing merged.")
    table(wo, ["Repository", "SBOM file", "Name", "Group", "Version", "Type", "Ecosystem", "Package URL", "Licence", "Status",
               "Identified by", "Why", "Next step", "bom-ref"],
          [[r["project"], r["sbom_file"], r["name"], r["group"], r["version"], r["type"], r["ecosystem"], r["purl"], r["licence"],
            r["status"], r["identified_by"], r["reason"], r["next_step"], r["bom_ref"]] for r in d["inventory"]],
          start=4, widths={8: 50, 12: 60, 13: 60, 14: 30})

    # ------------------------------------------------------------------ Unique Component Versions
    wu = wb.create_sheet("Unique Component Versions")
    heading(wu, "Unique Component Versions", "Each ecosystem + name + version once.")
    urows = []
    for u in sorted(d["uniq"], key=lambda x: (x["ecosystem"], x["name"].lower(), x["version"])):
        vs = d["by_vuln"].get((u["name"].lower(), u["version"]), [])
        ids = {_cve(v) for v in vs}
        top_sev = max((_sev(v) for v in vs), key=lambda s: RANK[s], default="")
        lic = d["lic"].get((u["name"].lower(), u["version"]), {})
        urows.append([u["name"], u["version"], u["ecosystem"], u["status"], u["occurrences"], len(u["projects"]), "; ".join(u["projects"][:6]) +
                      ("..." if len(u["projects"]) > 6 else ""), u["licence"] or lic.get("expression") or "", lic.get("decision") or "",
                      len(ids), top_sev, "; ".join(sorted({_fix(v) for v in vs if _fix(v)})), "; ".join(sorted(ids)[:6]) + ("..." if len(ids) > 6 else ""),
                      u["purl"]])
    table(wu, ["Name", "Version", "Ecosystem", "Status", "Occurrences", "Repositories", "Used in", "Licence", "Licence decision",
               "Vulnerabilities", "Worst severity", "Fixed in", "Advisories", "Package URL"], urows, start=4, sev_col=10,
          widths={1: 36, 7: 40, 13: 40, 14: 50})

    # ------------------------------------------------------------------ Repository-Component Mapping
    wm = wb.create_sheet("Repository-Component Mapping")
    heading(wm, "Repository-Component Mapping", "One row per repository and component version.")
    seen, mrows = set(), []
    shared = Counter((r["ecosystem"], r["name"].lower(), r["version"]) for r in {(r["project"], r["ecosystem"], r["name"], r["version"]): r
                                                                               for r in d["inventory"]}.values())
    for r in d["inventory"]:
        k = (r["project"], r["ecosystem"], r["name"].lower(), r["version"])
        if k in seen:
            continue
        seen.add(k)
        vs = d["by_vuln"].get((r["name"].lower(), r["version"]), [])
        mrows.append([r["project"], r["name"], r["version"], r["ecosystem"], r["status"], r["sbom_file"],
                      shared[(r["ecosystem"], r["name"].lower(), r["version"])], len({_cve(v) for v in vs}),
                      max((_sev(v) for v in vs), key=lambda s: RANK[s], default="")])
    mrows.sort(key=lambda x: (x[0], x[3], x[1].lower()))
    table(wm, ["Repository", "Component", "Version", "Ecosystem", "Status", "SBOM file", "Repositories using this version",
               "Vulnerabilities", "Worst severity"], mrows, start=4, sev_col=8, widths={1: 36, 2: 36, 6: 40})

    # ------------------------------------------------------------------ Correlation matrix
    wc = wb.create_sheet("Component-Vuln Correlation")
    heading(wc, "Component and Vulnerability Correlation Matrix",
            "Each vulnerability against the repositories it affects. A coloured cell means the repository uses the affected component version.")
    affected = defaultdict(set)
    vrow = {}
    for v in d["vulns"]:
        k = (str(v.get("package")), str(v.get("version")), _cve(v))
        affected[k].add(v["project"])
        vrow.setdefault(k, v)
    repo_cols = [n for n in d["names"]][:MAX_REPO_COLUMNS]
    head = ["Component", "Version", "Ecosystem", "Advisory", "Severity", "CVSS", "EPSS", "KEV", "Fixed in", "Repositories affected"] + repo_cols + \
           (["Other repositories"] if len(d["names"]) > MAX_REPO_COLUMNS else [])
    mx = []
    for k, v in sorted(vrow.items(), key=lambda kv: (-RANK[_sev(kv[1])], -(kv[1].get("kev") is True), kv[0])):
        aff = affected[k]
        mx.append([k[0], k[1], v.get("ecosystem") or "", k[2], _sev(v), v.get("cvss") or "", v.get("epss") if v.get("epss") is not None else "",
                   "Yes" if v.get("kev") else "", _fix(v), len(aff)] + ["●" if n in aff else "" for n in repo_cols] +
                  ([", ".join(sorted(aff - set(repo_cols)))] if len(d["names"]) > MAX_REPO_COLUMNS else []))
    table(wc, head, mx, start=4, sev_col=4, widths={1: 34, 4: 22, 10: 12})
    for i, row in enumerate(mx, 5):
        colour = SEV_FILL[row[4]]
        for j in range(11, 11 + len(repo_cols)):
            if wc.cell(row=i, column=j).value == "●":
                wc.cell(row=i, column=j).fill = PatternFill("solid", fgColor=colour)
                wc.cell(row=i, column=j).font = Font(name=F, color="FFFFFF", bold=True)
                wc.cell(row=i, column=j).alignment = Alignment(horizontal="center")
    for j in range(11, 11 + len(repo_cols)):
        wc.column_dimensions[get_column_letter(j)].width = 14
        wc.cell(row=4, column=j).alignment = Alignment(text_rotation=0, wrap_text=True, vertical="center")

    # ------------------------------------------------------------------ Input Inventory
    wi = wb.create_sheet("Input Inventory")
    heading(wi, "Input Inventory", "The SBOM files that were analysed and what was read from each.")
    irows = [[f["project"], f.get("file"), f.get("format") or "", f.get("components", ""), f.get("listed", ""), f.get("not_matched", ""),
              f.get("error") or "Read"] for f in d["files"]]
    table(wi, ["Repository", "File", "Format", "Components matched", "Components listed", "Not matched", "Result"], irows, start=4,
          widths={1: 36, 2: 50, 3: 60, 7: 40})
    put(wi, 6 + len(irows), 1, "Formats read: CycloneDX JSON and XML, SPDX JSON, and ZIP archives of them.", color="5A6772", size=9)

    # ------------------------------------------------------------------ detail tabs
    wv = wb.create_sheet("Vulnerabilities")
    heading(wv, "Vulnerabilities", "One row per vulnerability and repository.")
    table(wv, ["Repository", "Component", "Version", "Ecosystem", "Advisory", "Severity", "CVSS", "EPSS", "KEV", "Fixed in", "Dependency",
               "Reachable", "Title", "What to do"],
          [[v["project"], v.get("package"), v.get("version"), v.get("ecosystem") or "", _cve(v), _sev(v), v.get("cvss") or "",
            v.get("epss") if v.get("epss") is not None else "", "Yes" if v.get("kev") else "", _fix(v), v.get("dependency_type") or "",
            {True: "Yes", False: "No"}.get(v.get("reachable"), "Not assessed"), v.get("title") or "", v.get("remediation") or ""]
           for v in sorted(d["vulns"], key=lambda x: (-RANK[_sev(x)], str(x.get("package"))))],
          start=4, sev_col=5, widths={13: 60, 14: 70})
    wl = wb.create_sheet("Licences")
    heading(wl, "Licences", "Licence policy decision per component version. A policy check, not legal advice.")
    lrows, seen_l = [], set()
    for p in d["projects"]:
        for x in p.get("licences") or []:
            k = (x.get("package"), x.get("version"))
            if k in seen_l:
                continue
            seen_l.add(k)
            lrows.append([x.get("package"), x.get("version"), x.get("ecosystem") or "", x.get("expression") or "unknown", x.get("decision"),
                          x.get("category") or "", x.get("reason") or "", x.get("obligations") or ""])
    lrows.sort(key=lambda x: (["deny", "review", "allow"].index(x[4]) if x[4] in ("deny", "review", "allow") else 3, str(x[0])))
    table(wl, ["Component", "Version", "Ecosystem", "Licence", "Decision", "Category", "Reason", "Obligations"], lrows, start=4,
          widths={1: 36, 7: 70, 8: 70})
    we = wb.create_sheet("End of Life")
    heading(we, "End of Life", "Runtimes, frameworks, libraries and container image tags past their support date.")
    table(we, ["Repository", "Product", "Version", "Severity", "End-of-life date", "Upgrade to", "Finding", "What to do"],
          [[e["project"], e.get("eol_product") or e.get("package") or "", e.get("version") or "", _sev(e), e.get("eol_date") or "", e.get("fixed_version") or "",
            e.get("title") or "", e.get("remediation") or ""] for e in d["eol"]], start=4, sev_col=3, widths={7: 60, 8: 70})
    wg = wb.create_sheet("Coverage Gaps")
    heading(wg, "Coverage Gaps", "Components that were listed but not matched against advisory data, and the step that would cover each.")
    gaps = [r for r in d["inventory"] if r["status"] not in ("scanned", "learned")]
    table(wg, ["Repository", "SBOM file", "Name", "Version", "Status", "Why it was not matched", "Next step"],
          [[r["project"], r["sbom_file"], r["name"], r["version"], r["status"], r["reason"], r["next_step"]]
           for r in sorted(gaps, key=lambda x: (_status_rank(x["status"]), x["name"].lower()))], start=4, widths={6: 70, 7: 70})

    if findings is not None:
        wf = wb.create_sheet("Findings")
        heading(wf, "Findings", "Every finding in scope: code, secrets, infrastructure, containers, supply chain and dependencies.")
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        fs = sorted(findings, key=lambda f: (order.get(str(f.get("severity")).lower(), 4), -(f.get("mrs") or 0)))
        table(wf, ["Repository", "Engine", "Severity", "Risk score", "Status", "Rule", "Title", "File", "Line", "CWE", "Component", "Version",
                   "Fixed in", "Age (days)", "SLA (days)", "How to fix"],
              [[f.get("repo"), f.get("engine"), str(f.get("severity") or "").lower(), f.get("mrs"), f.get("status"), f.get("rule_id"),
                f.get("title"), f.get("file"), f.get("line"), f.get("cwe"), f.get("package"), f.get("version"), f.get("fixed_version"),
                f.get("age_days"), f.get("sla_days"), f.get("remediation") or ""] for f in fs],
              start=4, sev_col=2, widths={7: 60, 8: 40, 16: 70})
        wy = wb.create_sheet("Findings by Rule")
        heading(wy, "Findings by Rule", "Which rules fire most, and in how many repositories.")
        agg = defaultdict(lambda: {"n": 0, "repos": set(), "sev": "low", "title": "", "engine": ""})
        for f in findings:
            a = agg[f.get("rule_id") or f.get("title")]
            a["n"] += 1
            a["repos"].add(f.get("repo"))
            a["title"], a["engine"] = f.get("title") or "", f.get("engine") or ""
            if order.get(str(f.get("severity")).lower(), 4) < order.get(a["sev"], 4):
                a["sev"] = str(f.get("severity")).lower()
        table(wy, ["Rule", "Engine", "Severity", "Findings", "Repositories", "Title"],
              [[k, a["engine"], a["sev"], a["n"], len(a["repos"]), a["title"]] for k, a in
               sorted(agg.items(), key=lambda kv: (order.get(kv[1]["sev"], 4), -kv[1]["n"]))], start=4, sev_col=2, widths={1: 24, 6: 80})
    from openpyxl.worksheet.properties import PageSetupProperties
    for sh in wb.worksheets:                      # print on one page width, landscape
        sh.page_setup.orientation = "landscape"
        sh.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
        sh.page_setup.fitToWidth, sh.page_setup.fitToHeight = 1, 0
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def from_findings(findings: list[dict], name: str = "Vulnerability scan") -> dict:
    """An analysis record built from stored scan findings, one project per repository. The component tabs list the
    components that have findings; the full inventory is the repository's own SBOM."""
    from .report_enterprise import vuln_id
    by_repo = defaultdict(list)
    for f in findings:
        by_repo[f.get("repo") or "?"].append(f)
    projects = []
    for repo, fs in by_repo.items():
        vulns, eol_rows, inv, seen = [], [], [], set()
        for f in fs:
            if f.get("engine") in ("sca", "container") and f.get("package"):
                vulns.append({"package": f.get("package"), "version": f.get("version"), "ecosystem": f.get("ecosystem") or "",
                              "cve": vuln_id(f) or f.get("rule_id"), "severity": f.get("severity"), "cvss": f.get("cvss"), "epss": f.get("epss"),
                              "kev": bool(f.get("kev")), "fixed_version": f.get("fixed_version"), "title": f.get("title"),
                              "dependency_type": "direct" if f.get("direct") else "transitive", "reachable": f.get("reachable"),
                              "remediation": f.get("remediation") or ""})
                k = (f.get("ecosystem"), f.get("package"), f.get("version"))
                if k not in seen:
                    seen.add(k)
                    inv.append({"sbom_file": f.get("file") or "", "name": f.get("package"), "group": "", "version": f.get("version") or "",
                                "type": "library", "purl": "", "cpe": "", "bom_ref": "", "licence": "", "ecosystem": f.get("ecosystem") or "",
                                "status": "scanned", "reason": "Component with at least one finding.", "next_step": "", "identified_by": ""})
            elif f.get("rule_id", "").startswith("NM-EOL") or f.get("eol_date"):
                eol_rows.append({"eol_product": f.get("eol_product") or f.get("package"), "version": f.get("version"),
                                 "severity": f.get("severity"), "eol_date": f.get("eol_date"), "fixed_version": f.get("fixed_version"),
                                 "title": f.get("title"), "remediation": f.get("remediation")})
        projects.append({"name": repo, "files": [], "components": len(inv), "inventory": inv, "vulnerabilities": vulns, "licences": [],
                         "end_of_life": eol_rows, "summary": {"licence_decisions": {}}, "intelligence": {"sources": [], "errors": []}})
    return {"name": name, "combined": True, "source_projects": projects, "inventory": [], "intelligence": {"sources": [], "errors": []}}

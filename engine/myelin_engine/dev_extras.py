# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Developer-facing helpers: the text of a pull request comment, and how quickly each team closes findings.

Both are plain functions over data the product already holds. Posting a comment to a pull request is left to the caller
(a CI step or the provider's API); this module only writes the text, so it can be reviewed and tested without credentials.
"""
from datetime import datetime, timezone

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BADGE = {"running": "🟢 exploitable here", "reachable": "🟠 reachable", "unknown": "⚪ reachability not established"}


def reach(f: dict) -> str:
    """running = seen exploitable in a live workload; reachable = code path reaches it; else not established. Never "safe"."""
    if (f.get("runtime") or {}).get("exploitable_here"):
        return "running"
    if f.get("reachable") or (f.get("reachability") or {}).get("level") in ("reachable", "direct"):
        return "reachable"
    return "unknown"


def suggestion(change: dict) -> str | None:
    """A GitHub suggestion block when exactly one line changed, otherwise None (the fix is shown as a diff instead)."""
    a, b = (change.get("before") or "").splitlines(), (change.get("after") or "").splitlines()
    if len(a) != len(b):
        return None
    diff = [(x, y) for x, y in zip(a, b) if x != y]
    if len(diff) != 1:
        return None
    return "```suggestion\n" + diff[0][1] + "\n```"


def pr_comment(repo: str, findings: list[dict], proposals: dict | None = None, *, console_url: str = "", limit: int = 5) -> str:
    """Markdown for a pull request: counts, the few findings worth acting on, a suggested change where one exists."""
    proposals = proposals or {}
    fs = sorted(findings, key=lambda f: (SEV_ORDER.get(f.get("severity"), 9), -(f.get("mrs") or 0)))
    n = {s: sum(1 for f in fs if f.get("severity") == s) for s in ("critical", "high", "medium", "low")}
    head = f"### RAT Flea DevSec · {repo}\n"
    if not fs:
        return head + "\nNo open findings in this change.\n"
    out = [head, f"{len(fs)} open: " + ", ".join(f"{v} {k}" for k, v in n.items() if v) + ".\n"]
    for f in fs[:limit]:
        loc = f"`{f.get('file')}" + (f":{f['line']}`" if f.get("line") else "`")
        out.append(f"**{f.get('severity', '').title()} · {f.get('title')}**  \n{loc} · {BADGE[reach(f)]}"
                   + (" · in CISA KEV" if f.get("kev") else ""))
        p = proposals.get(f.get("id")) or {}
        ch = (p.get("changes") or [None])[0]
        if ch:
            one = suggestion(ch)
            out.append("Suggested change:\n" + (one if one else f"```diff\n{p.get('diff', '').strip()[:1500]}\n```")
                       + (f"\n{p['explanation']}" if p.get("explanation") else "")
                       + ("\n_Review before merging: this can change behaviour._" if p.get("review") else ""))
        elif p.get("guidance") or f.get("remediation"):
            out.append("How to fix: " + str(p.get("guidance") or f.get("remediation")))
        out.append("")
    if len(fs) > limit:
        out.append(f"{len(fs) - limit} more in the console" + (f": {console_url}" if console_url else "") + ".")
    out.append("_Reachability shows what was established, not a guarantee: “not established” does not mean unreachable._")
    return "\n".join(out) + "\n"


def _d(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def fix_rates(findings: list[dict], repos: list[dict], now: datetime | None = None, window_days: int = 90) -> list[dict]:
    """Per team (business unit, else owner): findings opened and fixed in the window, the share fixed, and the median days
    to fix. A team with nothing opened in the window shows no rate rather than 100%."""
    now = now or datetime.now(timezone.utc)
    team_of = {r["name"]: (r.get("business_unit") or r.get("owner") or "Unassigned") for r in repos}
    agg: dict[str, dict] = {}
    for f in findings:
        t = team_of.get(f.get("repo"), "Unassigned")
        a = agg.setdefault(t, {"team": t, "open": 0, "opened": 0, "fixed": 0, "days": [], "repos": set()})
        a["repos"].add(f.get("repo"))
        if f.get("status") == "open":
            a["open"] += 1
        seen, fixed = _d(f.get("first_seen")), _d(f.get("fixed_at"))
        if seen and (now - seen).days <= window_days:
            a["opened"] += 1
        if f.get("status") == "fixed" and fixed and (now - fixed).days <= window_days:
            a["fixed"] += 1
            if seen:
                a["days"].append(max((fixed - seen).days, 0))
    out = []
    for a in agg.values():
        d = sorted(a.pop("days"))
        a["repos"] = len(a["repos"])
        a["median_days_to_fix"] = d[len(d) // 2] if d else None
        a["fix_rate"] = round(100 * a["fixed"] / (a["fixed"] + a["open"])) if (a["fixed"] + a["open"]) else None
        out.append(a)
    return sorted(out, key=lambda a: (-a["open"], a["team"]))

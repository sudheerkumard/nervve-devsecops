# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Deterministic SPDX licence-expression parsing and policy evaluation.

This module deliberately does not provide legal advice or infer legal compatibility.
Unknown identifiers and malformed expressions require review, never implicit approval.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


_TOKEN = re.compile(r"\s*(\(|\)|\bAND\b|\bOR\b|\bWITH\b|[^\s()]+)", re.IGNORECASE)
_STRONG = {
    "AGPL-1.0", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "GPL-1.0", "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
    "SSPL-1.0", "EUPL-1.1", "EUPL-1.2",
}
_WEAK = {
    "LGPL-2.0", "LGPL-2.0-only", "LGPL-2.0-or-later",
    "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MPL-1.0", "MPL-1.1", "MPL-2.0",
    "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1",
    "CPL-1.0", "OSL-3.0",
}
_PERMISSIVE = {
    "0BSD", "Apache-1.1", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "BSD-3-Clause-Clear", "ISC", "MIT", "MIT-0", "Zlib", "BSL-1.0",
    "CC0-1.0", "Unlicense", "WTFPL", "Python-2.0", "PostgreSQL",
    "Artistic-2.0", "UPL-1.0",
}


_VENDOR = {"LicenseRef-MS-NET-Library"}


class LicenseExpressionError(ValueError):
    """Raised when an SPDX expression cannot be parsed safely."""


@dataclass(frozen=True)
class Token:
    value: str
    kind: str


def _tokens(expression: str) -> list[Token]:
    if not isinstance(expression, str) or not expression.strip():
        raise LicenseExpressionError("licence expression is empty")
    expression = expression.strip()
    out, pos = [], 0
    while pos < len(expression):
        match = _TOKEN.match(expression, pos)
        if not match:
            raise LicenseExpressionError(f"invalid token at offset {pos}")
        value = match.group(1)
        pos = match.end()
        upper = value.upper()
        kind = upper if upper in {"AND", "OR", "WITH"} else value if value in {"(", ")"} else "ID"
        out.append(Token(value, kind))
    return out


class _Parser:
    def __init__(self, expression: str):
        self.tokens = _tokens(expression)
        self.index = 0

    def peek(self, kind: str | None = None) -> bool:
        return self.index < len(self.tokens) and (kind is None or self.tokens[self.index].kind == kind)

    def take(self, kind: str | None = None) -> Token:
        if not self.peek(kind):
            got = self.tokens[self.index].value if self.peek() else "end of expression"
            raise LicenseExpressionError(f"expected {kind or 'token'}, got {got}")
        token = self.tokens[self.index]
        self.index += 1
        return token

    def parse(self) -> dict:
        node = self.parse_or()
        if self.peek():
            raise LicenseExpressionError(f"unexpected token {self.take().value}")
        return node

    def parse_or(self) -> dict:
        node = self.parse_and()
        while self.peek("OR"):
            self.take("OR")
            node = {"op": "OR", "args": [node, self.parse_and()]}
        return node

    def parse_and(self) -> dict:
        node = self.parse_with()
        while self.peek("AND"):
            self.take("AND")
            node = {"op": "AND", "args": [node, self.parse_with()]}
        return node

    def parse_with(self) -> dict:
        node = self.parse_primary()
        if self.peek("WITH"):
            self.take("WITH")
            if node.get("op") != "LICENSE":
                raise LicenseExpressionError("WITH must follow a single licence identifier")
            exception = self.take("ID").value
            if exception.upper() in {"AND", "OR", "WITH"}:
                raise LicenseExpressionError("invalid SPDX exception identifier")
            node = {"op": "WITH", "license": node["id"], "exception": exception}
        return node

    def parse_primary(self) -> dict:
        if self.peek("("):
            self.take("(")
            node = self.parse_or()
            self.take(")")
            return node
        ident = self.take("ID").value
        if ident.upper() in {"AND", "OR", "WITH"} or ident in {"(", ")"}:
            raise LicenseExpressionError(f"expected licence identifier, got {ident}")
        return {"op": "LICENSE", "id": ident}


def parse_expression(expression: str) -> dict:
    """Parse SPDX expression syntax into a small deterministic AST."""
    return _Parser(expression).parse()


_NETWORK = {"AGPL-1.0", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"}


def _classify(identifier: str) -> str:
    if identifier in _NETWORK:
        return "network_copyleft"
    if identifier in _STRONG:
        return "strong_copyleft"
    if identifier in _WEAK:
        return "weak_copyleft"
    if identifier in _PERMISSIVE:
        return "permissive"
    if identifier in _VENDOR:
        return "proprietary"
    # SPDX LicenseRef and DocumentRef values are custom and need a local mapping.
    return "unknown"


def _combine_and(items: list[dict]) -> dict:
    order = {"allow": 0, "review": 1, "deny": 2}
    decision = max((x["decision"] for x in items), key=lambda x: order[x])
    return {"decision": decision, "branches": items, "reason": "All AND branches apply; the strictest outcome governs."}


def _combine_or(items: list[dict]) -> dict:
    # An OR expression offers alternatives, but the system must not choose a
    # legal/commercial option on the customer's behalf. If every option is
    # allowed, the expression is allowed; otherwise require explicit review.
    all_allowed = all(x["decision"] == "allow" for x in items)
    decision = "allow" if all_allowed else "review"
    return {"decision": decision, "branches": items,
            "reason": "OR alternatives are retained for customer selection; no licence option is auto-selected."}


def evaluate_expression(expression: str, policy: dict | None = None) -> dict:
    """Evaluate an SPDX expression against explicit tenant policy rules.

    Policy keys: deny, require_approval, allow, unknown_action. Actions are deny,
    review or allow. Defaults are intentionally conservative.
    """
    policy = policy or {}
    deny = set(policy.get("deny", ["SSPL-1.0"]))
    approval = set(policy.get("require_approval", sorted(_STRONG | _WEAK)))
    allow = set(policy.get("allow", sorted(_PERMISSIVE)))
    unknown_action = policy.get("unknown_action", "review")
    if unknown_action not in {"deny", "review", "allow"}:
        raise ValueError("unknown_action must be deny, review or allow")
    ast = parse_expression(expression)

    def visit(node: dict) -> dict:
        op = node["op"]
        if op == "AND":
            return _combine_and([visit(x) for x in node["args"]])
        if op == "OR":
            return _combine_or([visit(x) for x in node["args"]])
        identifier = node["license"] if op == "WITH" else node["id"]
        category = _classify(identifier)
        if identifier in deny:
            decision, reason = "deny", "Identifier is explicitly denied by policy."
        elif identifier in approval:
            decision, reason = "review", "Identifier requires legal or compliance approval."
        elif identifier in allow:
            decision, reason = "allow", "Identifier is explicitly allowed by policy."
        else:
            decision, reason = unknown_action, "Identifier is not mapped by policy; manual review is required."
        result = {"decision": decision, "identifier": identifier, "category": category, "reason": reason}
        if op == "WITH":
            result["exception"] = node["exception"]
            result["decision"] = "review" if result["decision"] == "allow" else result["decision"]
            result["reason"] = "SPDX exception present; verify the exception's scope and applicability." if result["decision"] == "review" else result["reason"]
        return result

    result = visit(ast)
    return {"expression": expression, "ast": ast, **result, "policy_version": policy.get("version", "default-1"),
            "legal_advice": False}


# What each category means for the team using the component. Triage guidance, not legal advice.
OBLIGATIONS = {
    "permissive": "Keep the copyright and licence notice in your distribution (third-party notices file).",
    "weak_copyleft": "Changes to this component's own files must be published under the same licence. Using it "
                     "unmodified as a separate library from proprietary code is normally allowed.",
    "strong_copyleft": "If you distribute software that includes or links this component, the whole work must be "
                       "released as source code under the same licence.",
    "network_copyleft": "Offering the software to users over a network counts as distribution: the source of the "
                        "whole service must be made available under the same licence.",
    "unknown": "No usage rights are established until the licence is identified.",
    "proprietary": "A vendor licence, not an open-source one. Read its terms to confirm your use and redistribution "
                   "are covered; newer versions of the same package are often under MIT.",
}
_APACHE_NOTE = " Apache-2.0 also requires you to keep any NOTICE file and to state significant changes."


def explain(item: dict, package: str | None = None, version: str | None = None) -> dict:
    """A specific reason, the obligations and the recommended action for one component's licence decision."""
    expr = str(item.get("expression") or "unknown").strip()
    who = f"{package} {version}".strip() if package else "This component"
    cat = item.get("category") or "unknown"
    decision = item.get("decision")
    url = item.get("license_url")
    if expr.lower() in ("unknown", "", "noassertion", "none") and url:
        from . import vulndb
        reason = (f"{who} names no licence in the SBOM, only a licence URL ({url})"
                  + (" that does not identify the licence on its own." if vulndb.offline() else
                     ", and the text there could not be matched to a known licence."))
        return {"reason": reason, "obligations": OBLIGATIONS["unknown"],
                "action": "Open the licence URL, identify the licence and record it (an SPDX identifier) in the policy "
                          "or the package metadata. Newer versions of most packages declare an SPDX licence."}
    if expr.lower() in ("unknown", "", "noassertion", "none"):
        from . import vulndb
        reason = (f"{who} declares no licence in the SBOM, and the package registry could not be checked (offline scan)."
                  if vulndb.offline() else
                  f"{who} declares no licence in the SBOM, and none was found in its package registry metadata.")
        action = ("Find the licence in the project's repository (LICENSE file, pom.xml <licenses>, package metadata). "
                  "If it is your organisation's own package, add it to the policy as proprietary. Without a licence "
                  "you have no right to use or distribute it.")
        return {"reason": reason, "obligations": OBLIGATIONS["unknown"], "action": action}
    if item.get("category") == "unmapped_name":
        return {"reason": f"{who} names its licence in words ('{expr}') rather than with an SPDX identifier, and the "
                          "name is not one RAT Flea DevSec recognises.",
                "obligations": OBLIGATIONS["unknown"],
                "action": "Identify the licence and map the name to an SPDX identifier in the policy."}
    if item.get("category") == "invalid":
        return {"reason": f"'{expr}' is not a valid SPDX licence expression ({item.get('reason')}).",
                "obligations": OBLIGATIONS["unknown"],
                "action": "Correct the licence field at the source or map the text to an SPDX identifier."}
    branches = item.get("branches") or []
    if branches:
        parts = "; ".join(f"{b.get('identifier') or b.get('expression')} → {b.get('decision')}" for b in branches)
        kind = "a choice of licences" if " OR " in expr.upper() else "several licences that all apply"
        reason = f"{who} is under {kind} ({expr}): {parts}."
        if " OR " in expr.upper():
            action = ("Record which licence you use; choosing an allowed option resolves the review."
                      if decision != "allow" else "No action: every option is allowed by policy.")
        else:
            action = "Meet the obligations of every licence listed." if decision != "deny" else "Replace the component."
        obligations = " ".join(dict.fromkeys(OBLIGATIONS.get(b.get("category") or "unknown", "") for b in branches))
        return {"reason": reason, "obligations": obligations, "action": action}
    ident = item.get("identifier") or expr
    label = {"permissive": "a permissive licence", "weak_copyleft": "a weak (file-level) copyleft licence",
             "strong_copyleft": "a strong copyleft licence", "network_copyleft": "a network copyleft licence",
             "unknown": "a licence identifier the policy does not recognise",
             "proprietary": "a vendor (proprietary) licence"}.get(cat, "a licence")
    if decision == "deny":
        verdict = "Your policy denies it."
        action = "Replace the component, or obtain a commercial licence and record a policy exception."
    elif decision == "review":
        verdict = ("Your policy requires legal or compliance approval for it." if cat != "unknown"
                   else "It needs to be mapped before it can be approved.")
        action = ("Ask legal/compliance to confirm how the component is used (distributed, linked, network service) "
                  "and record the approval." if cat != "unknown"
                  else "Check the licence text; map it to an SPDX identifier or a LicenseRef in policy.")
    else:
        verdict = "Your policy allows it."
        action = "No action beyond keeping the licence notice."
    if item.get("exception"):
        verdict += f" It carries the exception {item['exception']}, which must be checked for your use."
    obligations = OBLIGATIONS.get(cat, OBLIGATIONS["unknown"]) + (_APACHE_NOTE if ident.startswith("Apache") else "")
    return {"reason": f"{who} is licensed under {ident}, {label}. {verdict}", "obligations": obligations,
            "action": action}


def evaluate_components(components: list[dict], policy: dict | None = None) -> list[dict]:
    """Return one licence decision per component without mutating source SBOM evidence."""
    results = []
    for component in components:
        expression = component.get("license") or component.get("licence") or "unknown"
        try:
            decision = evaluate_expression(expression, policy)
        except LicenseExpressionError as exc:
            words = " " in expression.strip() and not re.search(r"\b(AND|OR|WITH)\b|[()]", expression)
            decision = {"expression": expression, "decision": "review", "reason": str(exc),
                        "category": "unmapped_name" if words else "invalid",
                        "policy_version": (policy or {}).get("version", "default-1"), "legal_advice": False}
        decision["license_url"] = component.get("license_url")
        detail = explain(decision, component.get("name"), component.get("version"))
        decision.pop("license_url", None)
        results.append({"component": component.get("purl") or component.get("name"),
                        "package": component.get("name"), "version": component.get("version"),
                        **decision, "policy_reason": decision.get("reason"), **detail,
                        **{k: component[k] for k in ("license_source", "license_url") if component.get(k)}})
    return results


# ---------------------------------------------------------------------------------------------------------------
# Normalising what SBOM generators write in the licence field. Many tools emit placeholder text ("Unknown - See URL",
# "See license", "LICENSE.txt") with a licence URL beside it, or the licence's name in words ("MIT License"). Those
# are not malformed SPDX expressions: they are an undeclared licence with a pointer, or a name to map.
_PLACEHOLDER = re.compile(
    r"^\s*(?:unknown(?:\s*[-–:]\s*see\s+url)?|see\s+url|see\s+licen[cs]e(?:\s+(?:url|file))?|"
    r"licen[cs]e(?:\.(?:txt|md))?|copying(?:\.txt)?|custom|other|n/?a|none|noassertion|undefined|null|"
    r"\(none\)|not\s+specified|unspecified|declared\s+in\s+url)\s*$", re.IGNORECASE)

_NAME_TO_SPDX = {
    "mit license": "MIT", "the mit license": "MIT", "mit licence": "MIT", "expat": "MIT",
    "apache license, version 2.0": "Apache-2.0", "apache license 2.0": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "apache 2": "Apache-2.0", "apache license version 2.0": "Apache-2.0", "apache software license": "Apache-2.0",
    "the apache software license, version 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "bsd 3-clause license": "BSD-3-Clause", "new bsd license": "BSD-3-Clause", "bsd 3-clause": "BSD-3-Clause",
    "modified bsd license": "BSD-3-Clause", "bsd 2-clause license": "BSD-2-Clause", "simplified bsd license": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause", "isc license": "ISC", "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license, version 2.0": "MPL-2.0", "eclipse public license 2.0": "EPL-2.0",
    "eclipse public license - v 2.0": "EPL-2.0", "eclipse public license - v 1.0": "EPL-1.0",
    "gnu general public license v3.0": "GPL-3.0-only", "gnu general public license v2.0": "GPL-2.0-only",
    "gnu lesser general public license v2.1": "LGPL-2.1-only", "gnu lesser general public license v3.0": "LGPL-3.0-only",
    "gnu affero general public license v3.0": "AGPL-3.0-only", "microsoft public license": "MS-PL",
    "ms-pl": "MS-PL", "public domain": "LicenseRef-Public-Domain", "the unlicense": "Unlicense", "zlib license": "Zlib",
    "boost software license 1.0": "BSL-1.0", "creative commons zero v1.0 universal": "CC0-1.0",
}
_SPDX_CASE = {k.lower(): k for k in _PERMISSIVE | _WEAK | _STRONG | {"MS-PL", "MS-RL", "AGPL-3.0-only",
                                                                     "AGPL-3.0-or-later"}}

# Licence URLs that name their licence unambiguously. Anything else stays "URL only" for a person to check.
_URL_RULES = [
    (re.compile(r"licenses\.nuget\.org/(?P<expr>[^?#]+)", re.I), None),
    (re.compile(r"opensource\.org/licen[cs]es/(?P<id>[A-Za-z0-9.+\-]+?)(?:-license)?(?:\.php|\.html)?/?(?:[?#].*)?$", re.I), None),
    (re.compile(r"(?:www\.)?apache\.org/licenses/LICENSE-2\.0", re.I), "Apache-2.0"),
    (re.compile(r"gnu\.org/licenses/(?:old-licenses/)?(?P<gnu>a?gpl|lgpl)-(?P<v>[0-9.]+)", re.I), None),
    (re.compile(r"mozilla\.org/(?:en-US/)?MPL/2\.0", re.I), "MPL-2.0"),
    (re.compile(r"spdx\.org/licenses/(?P<id>[A-Za-z0-9.+\-]+?)(?:\.html)?/?$", re.I), None),
    (re.compile(r"choosealicense\.com/licenses/(?P<id>[a-z0-9.\-]+)/?$", re.I), None),
    # Microsoft's ".NET Library" licence used by early System.* and Microsoft.* packages (a vendor licence).
    (re.compile(r"go\.microsoft\.com/fwlink/\?LinkId=329770", re.I), "LicenseRef-MS-NET-Library"),
    (re.compile(r"dotnet\.microsoft\.com/.*/dotnet_library_license", re.I), "LicenseRef-MS-NET-Library"),
    # Licence files of the .NET Foundation repositories (MIT) and the historical ASP.NET repositories (Apache-2.0).
    (re.compile(r"github(?:usercontent)?\.com/dotnet/[^/]+/(?:blob/|raw/)?[^/]+/LICENSE(?:\.TXT|\.md)?", re.I), "MIT"),
    (re.compile(r"github(?:usercontent)?\.com/aspnet/[^/]+/(?:blob/|raw/)?[^/]+/LICENSE(?:\.TXT|\.md)?", re.I), "Apache-2.0"),
    (re.compile(r"bouncycastle\.org/(?:csharp/)?licen[cs]e\.html", re.I), "MIT"),
]
_GNU = {"gpl": "GPL", "lgpl": "LGPL", "agpl": "AGPL"}


def _spdx_id(text: str) -> str | None:
    t = (text or "").strip().strip("/")
    if not t:
        return None
    low = t.lower()
    if low in _SPDX_CASE:
        return _SPDX_CASE[low]
    if low in _NAME_TO_SPDX:
        return _NAME_TO_SPDX[low]
    return None


def licence_from_url(url: str | None) -> str | None:
    """SPDX expression a licence URL stands for, when the URL names it unambiguously."""
    from urllib.parse import unquote
    u = (url or "").strip()
    if not u:
        return None
    for rx, fixed in _URL_RULES:
        m = rx.search(u)
        if not m:
            continue
        if fixed:
            return fixed
        g = m.groupdict()
        if g.get("expr"):
            expr = unquote(g["expr"]).strip()
            try:
                _Parser(expr).parse()
                return expr
            except LicenseExpressionError:
                return None
        if g.get("gnu"):
            v = g["v"].rstrip(".")
            v = v if "." in v else v + ".0"
            return f"{_GNU[g['gnu'].lower()]}-{v}-only"
        if g.get("id"):
            return _spdx_id(g["id"]) or _spdx_id(g["id"].replace("-license", ""))
    return None


# Distinctive sentences of common licence texts, for a licence file fetched from its URL.
_TEXT_RULES = [
    (re.compile(r"GNU AFFERO GENERAL PUBLIC LICENSE\s+Version 3", re.I), "AGPL-3.0-only"),
    (re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3", re.I), "LGPL-3.0-only"),
    (re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1", re.I), "LGPL-2.1-only"),
    (re.compile(r"GNU GENERAL PUBLIC LICENSE\s+Version 3", re.I), "GPL-3.0-only"),
    (re.compile(r"GNU GENERAL PUBLIC LICENSE\s+Version 2", re.I), "GPL-2.0-only"),
    (re.compile(r"Mozilla Public License,?\s+(?:Version|v\.)\s*2\.0", re.I), "MPL-2.0"),
    (re.compile(r"Apache License,?\s+Version 2\.0", re.I), "Apache-2.0"),
    (re.compile(r"Microsoft Public License \(Ms-PL\)", re.I), "MS-PL"),
    (re.compile(r"This is free and unencumbered software released into the public domain", re.I), "Unlicense"),
    (re.compile(r"Permission to use, copy, modify, and/or distribute this software for any\s+purpose", re.I), "ISC"),
    (re.compile(r"Permission is hereby granted, free of charge, to any person obtaining a copy", re.I), "MIT"),
    (re.compile(r"Redistribution and use in source and binary forms.*?Neither the name", re.I | re.S), "BSD-3-Clause"),
    (re.compile(r"Redistribution and use in source and binary forms", re.I), "BSD-2-Clause"),
]


def licence_from_text(text: str) -> str | None:
    head = (text or "")[:20000]
    for rx, spdx in _TEXT_RULES:
        if rx.search(head):
            return spdx
    return None


def normalise(name: str | None, url: str | None = None) -> dict:
    """{"expression": SPDX or None, "url": licence URL or None, "how": where the expression came from}."""
    raw = (name or "").strip()
    url = (url or "").strip() or None
    if raw.lower().startswith(("http://", "https://")):
        url, raw = url or raw, ""
    if raw and not _PLACEHOLDER.match(raw):
        try:
            _Parser(raw).parse()
            if " " not in raw or any(op in raw.upper().split() for op in ("AND", "OR", "WITH")):
                return {"expression": _spdx_id(raw) or raw, "url": url, "how": "SBOM"}
        except LicenseExpressionError:
            pass
        mapped = _spdx_id(raw)
        if mapped:
            return {"expression": mapped, "url": url, "how": "licence name in the SBOM"}
        return {"expression": raw, "url": url, "how": "SBOM"}      # free text: evaluated (and flagged) as given
    from_url = licence_from_url(url)
    if from_url:
        return {"expression": from_url, "url": url, "how": "licence URL"}
    return {"expression": None, "url": url, "how": None}

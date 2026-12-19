# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Finding verification: a confidence and a verdict for every finding, with the checks that produced them.

Each engine has a starting confidence (how often that kind of rule is right in first-party production code). Each
check that applies moves it up or down, and the record keeps every check so a reviewer can see why:

  confirmed              0.90+   proven: a provider accepted the credential, the running app responded, a malicious
                                 advisory names the exact version, the vulnerable function is called
  likely                 0.70+   strong evidence, not proven
  needs_review           0.40+   a person should look
  likely_false_positive  < 0.40  the evidence points the other way (test code, placeholder, unreachable)

This runs offline on every scan. The console can add a second, model-based review for the findings that remain
uncertain (see backend ``ai.verify``); a model's verdict is recorded beside this one, never instead of it, and
neither changes a finding's status without a person.
"""
import math
import re

from . import calibration

PRIOR = {"dast": 0.75, "kspm": 0.75, "ciem": 0.7, "runtime": 0.75, "provenance": 0.8, "secrets": 0.6, "sast": 0.55, "sca": 0.7, "container": 0.7, "iac": 0.7, "cicd": 0.7,
         "cd": 0.7, "aibom": 0.55, "config": 0.65, "license": 0.9, "eol": 0.95, "supply": 0.6, "cspm": 0.8,
         "paths": 0.6, "mobile": 0.6, "privacy": 0.55}
TEST = re.compile(r"(^|/)(tests?|spec|__tests__|fixtures?|examples?|samples?|testdata|mocks?|demo)(/|$)|"
                  r"(_test|\.test|\.spec|_spec)\.\w+$", re.I)
DOCS = re.compile(r"\.(md|rst|adoc)$|(^|/)docs?/", re.I)
CODE_ENGINES = ("sast", "secrets", "iac", "cicd", "aibom", "config", "mobile", "privacy")
PLACEHOLDER = re.compile(r"(?i)(example|sample|dummy|placeholder|changeme|your[_-]?(key|token|password)|xxx+|<[^>]+>|"
                         r"\$\{[^}]+\}|test(ing)?[_-]?(key|token|secret))")
SANITISER = re.compile(r"(?i)\b(escape|sanitiz|sanitis|htmlspecialchars|encodeURIComponent|quote|parameteri[sz]|"
                       r"prepare(d)?Statement|bindParam|shlex\.quote|bleach|DOMPurify|validator\.)")
RULE_PRIOR = {  # deterministic configuration facts: the artefact either is there or is not
    "NM-SUP-004": 0.85, "NM-SUP-005": 0.85, "NM-SUP-006": 0.85, "NM-SUP-008": 0.85, "NM-SUP-009": 0.85,
    "NM-SUP-010": 0.85, "NM-SUP-013": 0.7, "NM-SUP-002": 0.5,
}
LEVELS = (("confirmed", 0.9), ("likely", 0.7), ("needs_review", 0.4), ("likely_false_positive", 0.0))


LOGIT_SCALE = 4.4      # a check's weight is a shift on the probability scale near 0.5; here it becomes a log-odds shift


def _shift(p: float, delta: float) -> float:
    """Combine one piece of evidence with the running confidence in log-odds, as independent evidence does in Bayes'
    rule: the same check moves a 0.5 finding a lot and a 0.95 finding a little, and the result never leaves (0, 1)."""
    p = min(0.995, max(0.005, p))
    z = math.log(p / (1 - p)) + LOGIT_SCALE * delta
    return 1 / (1 + math.exp(-z))


def _verdict(c: float) -> str:
    return next(v for v, t in LEVELS if c >= t)


def assess(f: dict) -> dict:
    eng = f.get("engine") or ""
    path = str(f.get("file") or "")
    ev = str(f.get("evidence") or "")
    c = RULE_PRIOR.get(f.get("rule_id"))
    measured = None
    if c is None:
        c, measured = calibration.prior(f.get("rule_id"), PRIOR.get(eng, 0.6))
    checks: list[dict] = []
    if measured:
        checks.append({"check": f"this rule was right in {measured['true']:g} of {measured['true'] + measured['false']:g} labelled cases "
                                f"(starting confidence {measured['rule_reliability']})", "effect": "sets", "weight": None,
                       "passed": measured["rule_reliability"] >= measured["engine_prior"]})
    proven = None

    def chk(name, delta, ok=True):
        nonlocal c
        c = _shift(c, delta)
        checks.append({"check": name, "effect": "raises" if delta > 0 else "lowers", "weight": round(delta, 2), "passed": ok})

    # ---- proof
    if eng == "secrets" and (f.get("validated") or f.get("validation") == "live"):
        proven = "the provider accepted the credential (live)"
    elif eng == "secrets" and f.get("validation") == "revoked":
        chk("the provider rejected the credential (revoked) — still rotate and purge it from history", -0.1)
    if f.get("malicious") and (f.get("advisory") or str(f.get("rule_id")) == "NM-SUP-001"):
        proven = "a malicious-package advisory or indicator names this exact version"
    if eng == "dast" and f.get("confirmed"):
        proven = "the attack was reproduced against the running application (payload reflected or executed)"
    elif eng == "dast" and f.get("rule_id") in ("NM-DAST-020", "NM-DAST-021", "NM-DAST-023"):
        proven = {"NM-DAST-020": "a second test identity read the first identity's object",
                  "NM-DAST-021": "the object was read without any credentials",
                  "NM-DAST-023": "a lower-privilege test identity called the privileged operation"}[f["rule_id"]]
    elif eng == "dast":
        chk("observed in the running application's responses", 0.1)
    reach = f.get("reachability") or {}
    if reach.get("level") == "function" and any(not x.get("test") for x in reach.get("calls") or []):
        if reach.get("source") == "advisory data":
            proven = f"the vulnerable function {reach['calls'][0]['symbol']} is called at {reach['calls'][0]['file']}:{reach['calls'][0]['line']}"
        else:
            chk(f"a function named in the advisory ({reach['calls'][0]['symbol']}) is called from production code", 0.15)
    # ---- location
    if TEST.search(path) or f.get("context") == "test":
        chk("in test, example or fixture code", -0.25, False)
    elif eng in CODE_ENGINES and (DOCS.search(path) or path.endswith(".txt") and eng != "iac" or f.get("context") == "documentation"):
        chk("in documentation", -0.3, False)
    elif path and eng in CODE_ENGINES:
        chk("in first-party production code or configuration", 0.05)
    # ---- engine-specific evidence
    if eng == "secrets":
        if PLACEHOLDER.search(ev):
            chk("the value looks like a placeholder", -0.4, False)
        if f.get("high_confidence"):
            chk("provider-specific credential format (prefix and checksum or fixed length)", 0.2)
        if f.get("source_tool") == "gitleaks" and f.get("commit"):
            chk("found in git history", 0.05)
    if eng in ("sast", "aibom"):
        if f.get("dataflow"):
            chk("untrusted input was traced to the dangerous call", 0.25)
        if SANITISER.search(ev):
            chk("a sanitiser or parameterised call appears on the matched line", -0.2, False)
        if len(f.get("scanner_sources") or []) > 1 or f.get("confirmed_by"):
            chk("reported independently by more than one analyser", 0.1)
    if eng in ("sca", "container"):
        lvl = reach.get("level")
        if lvl == "function_not_called":
            chk("imported, but the vulnerable functions are not called", -0.3, False)
        elif lvl == "not_imported" or f.get("reachable") is False:
            chk("the package is not imported by first-party code", -0.3, False)
        elif lvl == "import" or f.get("reachable") is True:
            chk("the package is imported by first-party code", 0.1)
        if f.get("dependency_type") in ("dev", "development", "test"):
            chk("development-only dependency", -0.15, False)
        if f.get("kev"):
            chk("exploited in the wild (CISA KEV)", 0.1)
        if len(f.get("scanner_sources") or []) > 1:
            chk("matched by more than one advisory source", 0.05)
        if f.get("detection") in ("binary", "banner", "heuristic"):
            chk(f"version detected from {f['detection']}, not a manifest", -0.1, False)
    if eng == "supply" and not f.get("malicious"):
        if f.get("suspicion_score"):
            chk(f"behavioural score {f['suspicion_score']}/10", 0.03 * int(f["suspicion_score"]))
        if f.get("lookalike_of"):
            chk("similarity to a popular name is a pattern match only", -0.1, False)
    if eng in ("iac", "cicd") and re.search(r"(?i)(^|/)(modules?/[^/]+/)?examples?/", path):
        chk("in a module example", -0.2, False)
    if proven:
        c = max(c, 0.97)
        checks.insert(0, {"check": proven, "effect": "proves", "weight": None, "passed": True})
    else:
        c = min(c, 0.89)                                  # "confirmed" is reserved for proof
    c = round(min(0.99, max(0.05, c)), 2)
    return {"confidence": c, "verdict": _verdict(c), "proven": bool(proven), "checks": checks, "method": "built-in"}


def annotate(findings: list[dict]) -> None:
    for f in findings:
        if f.get("engine") != "meta":
            v = assess(f)
            f["verification"] = v
            f["confidence"] = v["confidence"]


BANDS = ((0.85, 1.01, "0.85-1.00"), (0.70, 0.85, "0.70-0.85"), (0.40, 0.70, "0.40-0.70"), (0.0, 0.40, "below 0.40"))


def expected_false_positives(findings: list[dict]) -> list[dict]:
    """For each confidence band: how many findings, and how many of them are expected to be false (the sum of one
    minus the confidence). It is an estimate that is only as good as the calibration behind the confidences; the
    measured calibration for the rules is in docs/ACCURACY.md."""
    rows = []
    for lo, hi, label in BANDS:
        cs = [float(f["confidence"]) for f in findings if f.get("engine") != "meta" and isinstance(f.get("confidence"), (int, float))
              and lo <= f["confidence"] < hi]
        rows.append({"band": label, "findings": len(cs), "expected_false": round(sum(1 - x for x in cs), 1),
                     "expected_precision": round(sum(cs) / len(cs), 2) if cs else None})
    return rows


def summary(findings: list[dict]) -> dict:
    out = {v: 0 for v, _ in LEVELS}
    for f in findings:
        ver = f.get("verification")
        v = ver.get("verdict") if isinstance(ver, dict) else None
        if v:
            out[v] += 1
    return out

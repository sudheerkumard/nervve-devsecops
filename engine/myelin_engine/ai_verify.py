# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Optional model review of uncertain findings, with the code around them.

The built-in verification (``verify.py``) runs on every scan. For the findings it leaves uncertain, a model can read
the surrounding code and answer the question a reviewer would: can untrusted input reach this, is there a control in
the way, is this test or dead code? The answer is recorded beside the built-in verdict with the model's reasoning and
an exploit scenario; it never replaces it and never changes a finding's status.

Providers (environment, same names as the console):
  MYELIN_AI_PROVIDER   none (default) | anthropic | openai | azure_openai | local
  MYELIN_AI_MODEL      model or deployment name
  MYELIN_AI_ENDPOINT   base URL (required for azure_openai and local; a local OpenAI-compatible server such as
                       vLLM, Ollama or LM Studio keeps the review inside an air-gapped network)
  MYELIN_AI_KEY        API key (not needed for a local server without authentication)
  MYELIN_AI_SEND_CODE  true (default for the CLI, which runs where the code is) | false: send rule and location only

Secret values are never sent: secrets findings are reviewed from their rule, location and context only, and long
tokens are redacted from every code window.
"""
import json
import os
import re
import urllib.error
import urllib.request

TOKEN = re.compile(r"(sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
                   r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.-]+|[A-Za-z0-9+/=_-]{32,})")
VERDICTS = ("true_positive", "false_positive", "needs_review")
SYSTEM = ("You are a senior application security engineer verifying a static-analysis finding. Read the finding, the "
          "checks already run, and the code. Decide whether it is a real, exploitable issue in this code. Consider: can "
          "untrusted input reach the sink, is there validation, encoding or an authorisation check in the way, is the code "
          "test, example or dead code, is the vulnerable function actually used. Be conservative: answer needs_review when "
          "the code shown is not enough. Answer with JSON only: {\"verdict\": \"true_positive\"|\"false_positive\"|"
          "\"needs_review\", \"confidence\": 0.0-1.0, \"reasoning\": str (max 4 sentences, cite line numbers), "
          "\"exploit_scenario\": str or null, \"fix\": str or null}.")


def redact(text: str) -> str:
    return TOKEN.sub("[redacted]", str(text or ""))


def code_window(root: str | None, f: dict, radius: int = 12) -> str | None:
    if not root or not f.get("file") or f.get("engine") == "secrets":
        return None
    p = os.path.normpath(os.path.join(root, f["file"]))
    if not p.startswith(os.path.normpath(root)) or not os.path.isfile(p):
        return None
    try:
        lines = open(p, encoding="utf-8", errors="ignore").read().splitlines()
    except OSError:
        return None
    ln = int(f.get("line") or 1)
    lo, hi = max(1, ln - radius), min(len(lines), ln + radius)
    return "\n".join(f"{i:>5}{'>' if i == ln else ' '} {redact(lines[i - 1])[:240]}" for i in range(lo, hi + 1))


def prompt(f: dict, code: str | None = None) -> str:
    keep = ("rule_id", "title", "engine", "severity", "cwe", "cve", "package", "version", "file", "line", "remediation",
            "dependency_type", "exposure")
    ctx = {k: f.get(k) for k in keep if f.get(k) not in (None, "")}
    if f.get("engine") != "secrets" and f.get("evidence"):
        ctx["evidence"] = redact(f["evidence"])[:300]
    v = f.get("verification") or {}
    ctx["built_in_checks"] = [c["check"] for c in v.get("checks") or []][:12]
    ctx["built_in_verdict"] = v.get("verdict")
    r = f.get("reachability") or {}
    if r:
        ctx["reachability"] = {k: r.get(k) for k in ("level", "note", "symbols")} | \
                              {"calls": [f"{c['file']}:{c['line']} {redact(c['code'])}" for c in (r.get("calls") or [])[:4]]}
    out = "Finding:\n" + json.dumps(ctx, indent=1)
    if code:
        out += f"\n\nCode ({f.get('file')}, the marked line is the finding):\n{code}"
    return out


def parse(text: str | None) -> dict | None:
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.S)
    try:
        d = json.loads(m.group(0)) if m else None
    except ValueError:
        return None
    if not isinstance(d, dict) or d.get("verdict") not in VERDICTS:
        return None
    try:
        conf = max(0.0, min(1.0, float(d.get("confidence", 0.5))))
    except (TypeError, ValueError):
        conf = 0.5
    return {"verdict": d["verdict"], "confidence": round(conf, 2), "reasoning": str(d.get("reasoning") or "")[:1200],
            "exploit_scenario": (str(d["exploit_scenario"])[:800] if d.get("exploit_scenario") else None),
            "fix": (str(d["fix"])[:800] if d.get("fix") else None)}


def provider() -> dict:
    p = (os.environ.get("MYELIN_AI_PROVIDER") or "none").lower()
    p = p if p in ("anthropic", "openai", "azure_openai", "local") else "none"
    return {"provider": p, "model": os.environ.get("MYELIN_AI_MODEL") or {"anthropic": "claude-sonnet-5-5", "openai": "gpt-4.1"}.get(p, ""),
            "endpoint": (os.environ.get("MYELIN_AI_ENDPOINT") or "").rstrip("/")}


def call(system: str, user: str, key: str | None = None, max_tokens: int = 700, timeout: float = 60) -> str | None:
    """One model call over HTTPS (or HTTP to a local server). None when unconfigured or on any error."""
    p = provider()
    key = key if key is not None else os.environ.get("MYELIN_AI_KEY", "")
    if p["provider"] == "none" or (p["provider"] != "local" and not key) or (p["provider"] in ("local", "azure_openai") and not p["endpoint"]):
        return None
    if p["provider"] == "anthropic":
        url = (p["endpoint"] or "https://api.anthropic.com") + "/v1/messages"
        hdr = {"x-api-key": key, "anthropic-version": "2023-06-01"}
        body = {"model": p["model"], "max_tokens": max_tokens, "system": system, "messages": [{"role": "user", "content": user}]}
    else:
        if p["provider"] == "azure_openai":
            url, hdr = f"{p['endpoint']}/openai/deployments/{p['model']}/chat/completions?api-version=2024-10-21", {"api-key": key}
        else:
            base = p["endpoint"] or "https://api.openai.com"
            url = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
            hdr = {"Authorization": f"Bearer {key}"} if key else {}
        body = {"model": p["model"], "max_tokens": max_tokens, "temperature": 0,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "RAT-Flea-DevSec", **hdr})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # myelin:ignore[NM-SAST-010] -- operator-configured model endpoint
            d = json.loads(r.read())
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if p["provider"] == "anthropic":
        return "".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text")
    try:
        return d["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return None


def candidates(findings: list[dict], limit: int) -> list[dict]:
    """Uncertain findings first, most severe first; proven findings need no review."""
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    pool = [f for f in findings if f.get("engine") not in ("meta", "license", "eol")
            and not (f.get("verification") or {}).get("proven")
            and (f.get("verification") or {}).get("verdict") in ("needs_review", "likely", "likely_false_positive")]
    pool.sort(key=lambda f: ((f.get("verification") or {}).get("verdict") != "needs_review", rank.get(f.get("severity"), 5)))
    return pool[:limit]


def record(f: dict, review: dict, model: str) -> None:
    f["ai_review"] = {**review, "model": model}
    v = f.get("verification") or {}
    if v:
        agree = (review["verdict"] == "true_positive" and v.get("verdict") in ("confirmed", "likely")) or \
                (review["verdict"] == "false_positive" and v.get("verdict") == "likely_false_positive")
        v["model_verdict"], v["model_agrees"] = review["verdict"], agree


def run(findings: list[dict], root: str | None, limit: int = 25, send_code: bool | None = None) -> dict:
    """Review up to ``limit`` uncertain findings in place. Returns {"reviewed", "provider", "skipped"}."""
    p = provider()
    if p["provider"] == "none":
        return {"reviewed": 0, "provider": "none", "skipped": "MYELIN_AI_PROVIDER is not set"}
    send = (os.environ.get("MYELIN_AI_SEND_CODE", "true").lower() == "true") if send_code is None else send_code
    n = 0
    for f in candidates(findings, limit):
        rv = parse(call(SYSTEM, prompt(f, code_window(root, f) if send else None)))
        if rv:
            record(f, rv, f"{p['provider']} · {p['model']}")
            n += 1
    return {"reviewed": n, "provider": p["provider"], "model": p["model"]}

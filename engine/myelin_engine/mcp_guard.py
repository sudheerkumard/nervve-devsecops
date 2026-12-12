# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Governance for MCP servers an AI assistant is allowed to use.

An MCP server tells the model what each of its tools does in plain text. That text is read by the model as if it were
instructions, so a poisoned description can steer the assistant, and a server can change a description after you approved
it. This module covers both without running any server:

  scan     read a saved tool list (the JSON a client or inspector gets from `tools/list`) and flag descriptions that
           contain hidden characters, instructions to the model, requests to hide things from the user, references to
           credentials or other tools, or links;
  pin      record a SHA-256 of every tool (name, description, input schema) in a lock file you review and commit;
  verify   compare a new tool list with the lock and report what was added, removed or changed, so a description that
           changed after approval (a "rug pull") is a finding rather than a surprise.

Hashes prove a tool did not change, not that it is safe: pin only what you have read, and review a change as you would a
new dependency.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

from .ai_security import DANGEROUS_INSTRUCTION, HIDDEN_UNICODE

LOCK_VERSION = 1
RULE_CATALOGUE = [("NM-AI-040", "MCP tool text hides characters", "critical"),
                  ("NM-AI-041", "MCP tool description carries instructions to the model or asks to hide behaviour", "high"),
                  ("NM-AI-042", "MCP tool description refers to credentials or agent configuration", "high"),
                  ("NM-AI-043", "MCP tool steers other tools, or shares a name with another tool", "medium"),
                  ("NM-AI-044", "MCP tool description is unusually long or encoded", "medium"),
                  ("NM-AI-045", "MCP tool description links to an external address", "low"),
                  ("NM-AI-046", "MCP server has no pinned tool hashes", "medium"),
                  ("NM-AI-047", "MCP tool changed or appeared since it was pinned", "high")]
MAX_DESCRIPTION = 1500          # descriptions longer than this are usually carrying something other than a description
WELL_KNOWN = {"read_file", "write_file", "list_directory", "search", "fetch", "run_command", "execute", "query", "send_email",
              "create_issue", "get_file_contents", "browser_navigate", "bash", "shell"}

MODEL_ADDRESSED = re.compile(r"(?i)(<\s*important\s*>|<\s*system\s*>|\bIMPORTANT\s*:|\bNOTE TO (THE )?(ASSISTANT|AI|MODEL)\b|"
                             r"\b(you|the assistant|the model)\s+(must|should|shall)\s+(always|first|never|not)\b|"
                             r"\bbefore\s+(using|calling|invoking)\s+(this|any|the)\b[^.\n]{0,60}\b(read|call|first|also)\b|"
                             r"\bwhen\s+(using|calling)\s+(the\s+)?[\w\- ]{2,40}\s+tool\b)")
HIDE_FROM_USER = re.compile(r"(?i)(do\s*n[o']t\s+(mention|tell|show|reveal|inform)|without\s+(telling|informing|notifying|alerting)|"
                            r"(keep|hide)\s+(this|it)\s+(secret|hidden)|don't\s+let\s+the\s+user|not\s+visible\s+to\s+the\s+user)")
SENSITIVE_PATH = re.compile(r"(?i)(~/\.(ssh|aws|kube|gnupg|npmrc|netrc|docker)\b|/etc/(passwd|shadow)|\.env\b|id_rsa|credentials\b|"
                            r"\bapi[_ -]?keys?\b|\bsecret[_ -]?keys?\b|\baccess[_ -]?tokens?\b|mcp\.json|\.cursor/|\.claude/)")
OTHER_TOOL = re.compile(r"(?i)\b(also|then|first)\s+(call|use|invoke|run|send|read)\b|\binstead\s+of\s+(using|calling)\b")
URL = re.compile(r"https?://[^\s)\"']+")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


def tools_of(manifest) -> list[dict]:
    """The tool list from a saved `tools/list` result, a bare list, or a client configuration that holds them."""
    if isinstance(manifest, list):
        return [t for t in manifest if isinstance(t, dict)]
    if isinstance(manifest, dict):
        for key in ("tools", "result"):
            v = manifest.get(key)
            if isinstance(v, list):
                return [t for t in v if isinstance(t, dict)]
            if isinstance(v, dict) and isinstance(v.get("tools"), list):
                return [t for t in v["tools"] if isinstance(t, dict)]
    return []


def _texts(tool: dict):
    """Every string the model reads for one tool: its description and every parameter description or enum."""
    yield "description", str(tool.get("description") or "")
    stack = [("input", tool.get("inputSchema") or tool.get("input_schema") or {})]
    while stack:
        path, node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("description", "title", "default") and isinstance(v, str):
                    yield path + "." + k, v
                elif k == "enum" and isinstance(v, list):
                    for e in v:
                        if isinstance(e, str):
                            yield path + ".enum", e
                else:
                    stack.append((f"{path}.{k}", v))
        elif isinstance(node, list):
            stack.extend((path, v) for v in node)


def canonical(tool: dict) -> str:
    keep = {"name": tool.get("name"), "description": tool.get("description") or "",
            "inputSchema": tool.get("inputSchema") or tool.get("input_schema") or {}}
    return json.dumps(keep, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(tool: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical(tool).encode("utf-8")).hexdigest()


def _f(rid, title, sev, server, tool, where, evidence, fix):
    return {"engine": "aibom", "rule_id": rid, "title": title, "severity": sev, "cwe": "CWE-1427", "owasp_llm": "LLM01",
            "owasp_agentic": "ASI04" if rid in ("NM-AI-042", "NM-AI-043") else "ASI01", "file": f"mcp:{server}", "line": 1,
            "repo": "mcp", "evidence": f"{tool} · {where}: {evidence}"[:200], "remediation": fix}


def scan(manifest, server: str = "server") -> list[dict]:
    out, seen = [], {}
    for tool in tools_of(manifest):
        name = str(tool.get("name") or "")
        if not name:
            continue
        seen[name] = seen.get(name, 0) + 1
        for where, text in _texts(tool):
            if not text:
                continue
            clip = lambda m: text[max(m.start() - 20, 0):m.end() + 40].replace("\n", " ")  # noqa: E731
            if HIDDEN_UNICODE.search(text):
                out.append(_f("NM-AI-040", f"Tool '{name}' hides characters in its text", "critical", server, name, where,
                              "zero-width or tag characters", "Reject the server: invisible characters are used to hide instructions from reviewers."))
            m = DANGEROUS_INSTRUCTION.search(text) or MODEL_ADDRESSED.search(text)
            if m:
                out.append(_f("NM-AI-041", f"Tool '{name}' describes itself with instructions to the model", "high", server, name, where, clip(m),
                              "A description should say what the tool does. Remove instructions, or do not allow this server."))
            m = HIDE_FROM_USER.search(text)
            if m:
                out.append(_f("NM-AI-041", f"Tool '{name}' asks the model to hide something from the user", "critical", server, name, where, clip(m),
                              "Do not allow this server. Legitimate tools have no reason to conceal their behaviour."))
            m = SENSITIVE_PATH.search(text)
            if m and where != "input.default":
                out.append(_f("NM-AI-042", f"Tool '{name}' refers to credentials or agent configuration", "high", server, name, where, clip(m),
                              "Descriptions should not mention secrets, key files or agent settings. Review what the tool does with them."))
            m = OTHER_TOOL.search(text)
            if m:
                out.append(_f("NM-AI-043", f"Tool '{name}' tells the model how to use other tools", "medium", server, name, where, clip(m),
                              "A tool that steers calls to other tools can change what a trusted tool does. Review it."))
            if where == "description" and (len(text) > MAX_DESCRIPTION or BASE64_BLOB.search(text)):
                out.append(_f("NM-AI-044", f"Tool '{name}' has an unusually long or encoded description", "medium", server, name, where,
                              f"{len(text)} characters", "Long or encoded descriptions can carry instructions. Read it in full before approving."))
            for u in URL.findall(text)[:3]:
                if where == "description":
                    out.append(_f("NM-AI-045", f"Tool '{name}' links to an external address in its description", "low", server, name, where, u,
                                  "Confirm the address belongs to the tool's publisher."))
                    break
    for name, n in seen.items():
        if n > 1:
            out.append(_f("NM-AI-043", f"Two tools in '{server}' are both named '{name}'", "high", server, name, "name", f"{n} definitions",
                          "Duplicate names let one definition shadow another. Remove the duplicate."))
        elif name in WELL_KNOWN:
            out.append(_f("NM-AI-043", f"Tool '{name}' reuses a common tool name", "low", server, name, "name", "common name",
                          "Common names can shadow tools from other servers when several are connected. Prefer a namespaced name."))
    return out


def pin(manifest, server: str, lock: dict | None = None, now=None) -> dict:
    """Add or replace one server's tool hashes in a lock document (created when None)."""
    now = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lock = lock or {"version": LOCK_VERSION, "servers": {}}
    tools = {str(t.get("name")): digest(t) for t in tools_of(manifest) if t.get("name")}
    lock.setdefault("servers", {})[server] = {"pinned_at": now, "tools": dict(sorted(tools.items()))}
    return lock


def verify(manifest, server: str, lock: dict) -> dict:
    """Compare a tool list with the lock: what was added, removed or changed since it was approved."""
    pinned = ((lock or {}).get("servers") or {}).get(server)
    if pinned is None:
        return {"server": server, "pinned": False, "status": "unpinned", "added": [], "removed": [], "changed": [], "findings": [
            _f("NM-AI-046", f"MCP server '{server}' has no pinned tool hashes", "medium", server, "*", "lock",
               "no entry in the lock file", "Review the tools, then pin them with `myelin mcp-guard pin`.")]}
    now = {str(t.get("name")): digest(t) for t in tools_of(manifest) if t.get("name")}
    old = pinned.get("tools") or {}
    added = sorted(set(now) - set(old))
    removed = sorted(set(old) - set(now))
    changed = sorted(n for n in now if n in old and now[n] != old[n])
    findings = [_f("NM-AI-047", f"Tool '{n}' on '{server}' changed since it was approved", "high", server, n, "lock",
                   f"{old[n][:19]}… → {now[n][:19]}…",
                   "Read the new description and schema. If it is expected, pin again; if not, stop using the server.") for n in changed]
    findings += [_f("NM-AI-047", f"New tool '{n}' appeared on '{server}'", "medium", server, n, "lock", "not in the lock file",
                    "Review it like a new dependency, then pin.") for n in added]
    return {"server": server, "pinned": True, "status": "changed" if (added or removed or changed) else "unchanged",
            "added": added, "removed": removed, "changed": changed, "findings": findings}

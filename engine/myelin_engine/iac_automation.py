# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Configuration-management and infrastructure-as-code programs: Ansible (playbooks, roles, inventories, ansible.cfg) and
Pulumi (stack configuration and programs in TypeScript/JavaScript, Python, Go, C# and YAML).

Rules NM-ANS-0xx and NM-PUL-0xx, reported by the iac engine. Original work: not derived from any third-party rule registry.
Files are parsed, never executed.
"""
from __future__ import annotations

import os
import re

import yaml

SKIP = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "target", "__pycache__", "collections",
        "site-packages", ".tox", ".pulumi"}
MAX = 1_000_000
DOMAINS = {"network": "Network security", "data": "Data security", "compute": "Compute and workload security",
           "identity": "Identity and access", "logging": "Logging and monitoring"}
SECRET_KEY = re.compile(r"(?i)(?:^|_|\b)(?:pass(?:word|wd)?|secret|token|api_?key|private_?key|access_?key|client_?secret|"
                        r"auth_?key|credential|vault_pass|become_pass|ansible_(?:ssh_|become_)?pass(?:word)?)(?:$|_|\b)")
PLACEHOLDER = re.compile(r"(?i)^(?:|changeme|change_me|<.*>|\$\{.*\}|xxx+|\*+|todo|tbd|none|null|false|true|example|placeholder|"
                         r"secret|password|dummy|test|lookup\(.*\)|.*\{\{.*\}\}.*)$")

# id: (domain, severity, title, fix, cwe)
RULES = {
    "NM-ANS-001": ("compute", "high", "Ansible task pipes a download straight into a shell",
                   "Download with get_url (checksum: set), verify it, then run it; or install from a signed package repository.",
                   "CWE-494"),
    "NM-ANS-002": ("network", "high", "Ansible task disables TLS certificate validation",
                   "Remove validate_certs: false; install the internal CA on the control node if the certificate is private.",
                   "CWE-295"),
    "NM-ANS-003": ("network", "medium", "Ansible task downloads over plain HTTP",
                   "Use an https:// URL and set checksum: on get_url so a tampered file is rejected.", "CWE-319"),
    "NM-ANS-004": ("logging", "medium", "Ansible task handles a secret without no_log",
                   "Add no_log: true to tasks that take passwords, tokens or keys so they are not printed or logged.", "CWE-532"),
    "NM-ANS-005": ("data", "medium", "Ansible task sets world-writable permissions",
                   "Use the least permissive mode (for example 0640 for files, 0750 for directories) and set owner/group.",
                   "CWE-732"),
    "NM-ANS-006": ("network", "medium", "SSH host key checking is disabled",
                   "Remove host_key_checking = False / StrictHostKeyChecking=no; distribute known_hosts from your inventory "
                   "or use SSH certificates.", "CWE-322"),
    "NM-ANS-007": ("identity", "high", "Plaintext secret in Ansible variables",
                   "Encrypt the value with ansible-vault (or look it up from a secrets manager) and rotate it.", "CWE-798"),
    "NM-ANS-008": ("compute", "high", "Package signature checks disabled",
                   "Remove disable_gpg_check / allow_unauthenticated / trusted=yes and import the repository's signing key.",
                   "CWE-494"),
    "NM-ANS-009": ("identity", "medium", "Passwordless sudo for all commands",
                   "Limit NOPASSWD to the specific commands the account needs, or require a password.", "CWE-250"),
    "NM-ANS-010": ("compute", "medium", "Host firewall or SELinux turned off",
                   "Keep the firewall and SELinux enforcing; open only the ports the service needs.", "CWE-693"),
    "NM-ANS-011": ("identity", "medium", "SSH server allows root or password login",
                   "Set PermitRootLogin no (or prohibit-password) and PasswordAuthentication no; use keys and a named account.",
                   "CWE-287"),
    "NM-PUL-001": ("identity", "high", "Plaintext secret in Pulumi stack configuration",
                   "Store it with pulumi config set --secret (the value becomes secure:) or reference a secrets manager; rotate "
                   "the exposed value.", "CWE-798"),
    "NM-PUL-002": ("data", "high", "Pulumi storage bucket is publicly readable",
                   "Use a private ACL, enable the S3 public access block (or GCS public access prevention) and share through "
                   "signed URLs or a CDN origin identity.", "CWE-284"),
    "NM-PUL-003": ("network", "high", "Pulumi security group opens an administrative port to the internet",
                   "Restrict SSH/RDP to a bastion, VPN or specific CIDR ranges; prefer SSM Session Manager or Azure Bastion.",
                   "CWE-284"),
    "NM-PUL-004": ("data", "high", "Pulumi database is publicly accessible", "Set publiclyAccessible: false and reach the "
                   "database through private networking.", "CWE-284"),
    "NM-PUL-005": ("data", "medium", "Pulumi database or volume storage is not encrypted",
                   "Set storageEncrypted / encrypted: true (with a customer-managed KMS key for sensitive data).", "CWE-311"),
    "NM-PUL-006": ("data", "medium", "Pulumi KMS key rotation is disabled", "Set enableKeyRotation: true.", "CWE-320"),
    "NM-PUL-007": ("data", "medium", "Pulumi Azure storage allows public blobs or old TLS",
                   "Set allowBlobPublicAccess: false and minimumTlsVersion: TLS1_2.", "CWE-284"),
    "NM-PUL-008": ("data", "medium", "Pulumi GCS bucket without uniform bucket-level access",
                   "Set uniformBucketLevelAccess: true and publicAccessPrevention: enforced.", "CWE-284"),
    "NM-PUL-009": ("network", "medium", "Pulumi load balancer or listener uses plain HTTP",
                   "Use HTTPS (protocol HTTPS with a certificate) and redirect port 80 to 443.", "CWE-319"),
}


def _f(rid, rel, line, repo, ev, **kw):
    dom, sev, title, fix, cwe = RULES[rid]
    return {"engine": "iac", "rule_id": rid, "domain": dom, "category": DOMAINS[dom], "title": kw.pop("title", title),
            "severity": kw.pop("severity", sev), "cwe": cwe, "repo": repo, "file": rel, "line": line, "evidence": str(ev)[:200],
            "remediation": fix, "tool": "ansible" if rid.startswith("NM-ANS") else "pulumi", **kw}


class _Loader(yaml.SafeLoader):
    pass


def _vault(loader, node):
    return {"__vault__": True}


_Loader.add_constructor("!vault", _vault)
_Loader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))


def _load(text):
    try:
        return list(yaml.load_all(text, Loader=_Loader))
    except yaml.YAMLError:
        return None


def _line(text, needle, start=0):
    i = text.find(needle, start) if needle else -1
    return text.count("\n", 0, i) + 1 if i >= 0 else None


# --------------------------------------------------------------------------- Ansible
ANSIBLE_DIRS = re.compile(r"(^|/)(roles/[^/]+/(tasks|handlers|defaults|vars|meta)|playbooks?|group_vars|host_vars|inventor(?:y|ies))(/|$)")
ANSIBLE_HINT = re.compile(r"(?m)^\s*-?\s*(?:hosts|tasks|roles|become|gather_facts|ansible\.builtin\.\w+|import_playbook|"
                          r"include_tasks|import_tasks|include_role)\s*:")
MODULE_KEYS = re.compile(r"^(?:ansible\.(?:builtin|posix|windows)\.|community\.\w+\.|)(\w+)$")
NO_ARG = {"name", "when", "become", "become_user", "become_method", "tags", "register", "notify", "loop", "with_items", "vars",
          "environment", "delegate_to", "run_once", "ignore_errors", "changed_when", "failed_when", "until", "retries", "delay",
          "no_log", "args", "block", "rescue", "always", "listen", "check_mode", "diff", "loop_control", "throttle", "timeout"}


def _tasks(node):
    """Every task dict in a playbook / task file, including blocks, pre_tasks and handlers."""
    if isinstance(node, list):
        for x in node:
            yield from _tasks(x)
    elif isinstance(node, dict):
        if any(k in node for k in ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always")):
            for k in ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always"):
                yield from _tasks(node.get(k) or [])
            if "block" not in node:
                return
        mods = [k for k in node if isinstance(k, str) and k not in NO_ARG and MODULE_KEYS.match(k)]
        if mods and "hosts" not in node:
            yield node


def _module(task):
    for k, v in task.items():
        if isinstance(k, str) and k not in NO_ARG:
            m = MODULE_KEYS.match(k)
            if m:
                args = v if isinstance(v, dict) else {}
                if isinstance(v, str):
                    args = {"_raw": v}
                    for kv in re.finditer(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)", v):
                        args.setdefault(kv.group(1), kv.group(2).strip("'\""))
                if isinstance(task.get("args"), dict):
                    args = {**task["args"], **args}
                return m.group(1), args
    return None, {}


def _falsy(v):
    return v is False or str(v).strip().lower() in ("false", "no", "0", "off")


def _truthy(v):
    return v is True or str(v).strip().lower() in ("true", "yes", "1", "on")


def ansible_task_findings(task, rel, repo, text):
    out = []
    mod, a = _module(task)
    if not mod:
        return out
    name = task.get("name") or mod
    ln = _line(text, str(task.get("name"))) if task.get("name") else None
    cmd = a.get("cmd") or a.get("_raw") or a.get("argv") or ""
    cmd = " ".join(cmd) if isinstance(cmd, list) else str(cmd)
    if mod in ("shell", "command", "raw", "win_shell") and re.search(r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^|;&]*\|\s*(?:sudo\s+)?"
                                                                     r"(?:ba|z|k|da)?sh\b|\|\s*(?:sudo\s+)?python3?\b|\|\s*iex\b", cmd):
        out.append(_f("NM-ANS-001", rel, ln, repo, f"{name}: {cmd[:120]}"))
    if any(_falsy(a.get(k)) for k in ("validate_certs", "validate_certs_on_fail")) or _falsy(task.get("validate_certs")):
        out.append(_f("NM-ANS-002", rel, ln, repo, f"{name}: {mod} validate_certs: false"))
    url = a.get("url") or a.get("src") or a.get("repo") or a.get("baseurl") or a.get("key") or ""
    if mod in ("get_url", "uri", "apt_key", "rpm_key", "yum_repository", "apt_repository", "unarchive", "pip", "yum", "dnf",
               "apt", "package", "win_get_url") and re.match(r"http://(?!localhost|127\.)", str(url)):
        out.append(_f("NM-ANS-003", rel, ln, repo, f"{name}: {url}"))
    if not _truthy(task.get("no_log")):
        secret_args = [k for k, v in a.items() if k != "_raw" and SECRET_KEY.search(str(k)) and v not in (None, "", False)
                       and not str(k).endswith(("_file", "_path", "_length", "_policy", "_expire", "_lock"))]
        if mod == "user" and "password" in a and "{{" not in str(a.get("password")) and str(a.get("password", "")).startswith("$"):
            secret_args = []                                        # a pre-hashed crypt string, not a secret in clear
        if secret_args:
            out.append(_f("NM-ANS-004", rel, ln, repo, f"{name}: {mod} takes {', '.join(secret_args[:3])} without no_log"))
    mode = a.get("mode", "")
    mode = format(mode, "o") if isinstance(mode, int) and not isinstance(mode, bool) else str(mode).strip("'\"")
    if mod in ("file", "copy", "template", "get_url", "unarchive", "assemble", "lineinfile", "blockinfile") and mode and (
            re.fullmatch(r"0?[0-7]?[0-7][0-7][2367]", mode) or re.search(r"[oa][+=][rwx]*w", mode)):
        out.append(_f("NM-ANS-005", rel, ln, repo, f"{name}: mode {mode}", severity="high" if mode.endswith("777") else "medium"))
    if any(_truthy(a.get(k)) for k in ("disable_gpg_check", "allow_unauthenticated", "skip_signature_check", "nogpgcheck")) \
            or _falsy(a.get("gpgcheck")) or "trusted=yes" in str(a.get("repo", "")):
        out.append(_f("NM-ANS-008", rel, ln, repo, f"{name}: {mod} signature check disabled"))
    line_val = str(a.get("line", "")) + " " + str(a.get("block", "")) + " " + str(a.get("content", ""))
    if re.search(r"NOPASSWD:\s*ALL", line_val):
        out.append(_f("NM-ANS-009", rel, ln, repo, f"{name}: {line_val.strip()[:100]}"))
    if re.search(r"(?im)^\s*PermitRootLogin\s+yes|^\s*PasswordAuthentication\s+yes", line_val):
        out.append(_f("NM-ANS-011", rel, ln, repo, f"{name}: {line_val.strip()[:100]}"))
    svc = str(a.get("name", ""))
    if (mod in ("ufw",) and str(a.get("state")) == "disabled") or (mod == "selinux" and str(a.get("state")) in ("disabled", "permissive")) \
            or (mod in ("service", "systemd", "systemd_service") and re.fullmatch(r"firewalld|ufw|iptables|nftables", svc)
                and (str(a.get("state")) == "stopped" or _falsy(a.get("enabled")))):
        out.append(_f("NM-ANS-010", rel, ln, repo, f"{name}: {mod} {svc or ''} {a.get('state', '')}".strip()))
    return out


def ansible_vars_findings(data, rel, repo, text):
    out = []

    def walk(node, path):
        if isinstance(node, dict):
            if node.get("__vault__"):
                return
            for k, v in node.items():
                walk(v, path + [str(k)])
        elif isinstance(node, (str, int)) and path:
            key = path[-1]
            val = str(node)
            if SECRET_KEY.search(key) and not PLACEHOLDER.match(val.strip()) and len(val) >= 6 and "{{" not in val \
                    and not val.startswith("$ANSIBLE_VAULT") and not re.match(r"^\$[1-6y]\$", val) \
                    and not key.endswith(("_file", "_path", "_length", "_policy", "_url", "_name", "_user", "_id")):
                out.append(_f("NM-ANS-007", rel, _line(text, key + ":"), repo, f"{'.'.join(path)[-80:]} = {val[:3]}…"))
    walk(data, [])
    return out[:20]


def ansible_cfg_findings(text, rel, repo):
    out = []
    m = re.search(r"(?im)^\s*host_key_checking\s*=\s*(?:false|no|0)\b", text)
    if m:
        out.append(_f("NM-ANS-006", rel, text.count("\n", 0, m.start()) + 1, repo, m.group(0).strip()))
    return out


def is_ansible(rel, text):
    return bool(ANSIBLE_DIRS.search(rel)) or (bool(ANSIBLE_HINT.search(text)) and re.search(
        r"(?m)^\s*-?\s*(?:hosts|tasks)\s*:|ansible\.builtin\.", text) is not None)


def scan_ansible_file(text, rel, repo):
    out = []
    docs = _load(text)
    if not docs:
        return out
    if re.search(r"(^|/)(group_vars|host_vars|defaults|vars)(/|$)", rel) or re.search(r"(^|/)(vars|secrets?)[^/]*\.ya?ml$", rel):
        for d in docs:
            out += ansible_vars_findings(d, rel, repo, text)
        if re.search(r"(?m)StrictHostKeyChecking=no", text):
            out.append(_f("NM-ANS-006", rel, _line(text, "StrictHostKeyChecking=no"), repo, "StrictHostKeyChecking=no"))
        return out
    for d in docs:
        for play in (d if isinstance(d, list) else [d]):
            if isinstance(play, dict) and isinstance(play.get("vars"), dict):
                out += ansible_vars_findings(play["vars"], rel, repo, text)
        for t in _tasks(d):
            out += ansible_task_findings(t, rel, repo, text)
    if re.search(r"StrictHostKeyChecking=no", text):
        out.append(_f("NM-ANS-006", rel, _line(text, "StrictHostKeyChecking=no"), repo, "StrictHostKeyChecking=no"))
    return out


# --------------------------------------------------------------------------- Pulumi
PUL_IMPORT = re.compile(r"@pulumi/|^\s*import\s+pulumi|from\s+pulumi|github\.com/pulumi/pulumi|using\s+Pulumi|^runtime:\s*yaml", re.M)
TRUE = r"(?:pulumi\.Bool\(\s*)?(?:true|True)\b"
FALSE = r"(?:pulumi\.Bool\(\s*)?(?:false|False)\b"


def _k(name):
    """camelCase key -> regex matching camelCase, snake_case and PascalCase spellings."""
    parts = re.findall(r"[a-z]+|[A-Z][a-z]*|\d+", name)
    return r"\b" + r"_?".join(f"[{p[0].lower()}{p[0].upper()}]{re.escape(p[1:].lower())}" for p in parts) + r"\b\s*[:=]\s*"


PUL_CHECKS = [
    ("NM-PUL-002", _k("acl") + r"(?:\w+\.)*(?:[\"']public-read(?:-write)?[\"']|PublicRead(?:Write)?|public_read(?:_write)?)", None),
    ("NM-PUL-002", _k("blockPublicAcls") + FALSE + r"|" + _k("restrictPublicBuckets") + FALSE, None),
    ("NM-PUL-002", r"[\"']allUsers[\"']|[\"']allAuthenticatedUsers[\"']", r"(?i)bucket"),
    ("NM-PUL-004", _k("publiclyAccessible") + TRUE, None),
    ("NM-PUL-005", _k("storageEncrypted") + FALSE + r"|" + _k("encrypted") + FALSE, None),
    ("NM-PUL-006", _k("enableKeyRotation") + FALSE, None),
    ("NM-PUL-007", _k("allowBlobPublicAccess") + TRUE + r"|" + _k("minimumTlsVersion") + r"(?:\w+\.)*[\"']?(?:TLS1_0|TLS1_1|Tls1_0|Tls1_1)", None),
    ("NM-PUL-008", _k("uniformBucketLevelAccess") + FALSE, None),
    ("NM-PUL-009", _k("protocol") + r"[\"']HTTP[\"']", r"(?i)listener|loadbalancer|lb\.|elb|alb"),
]
PUL_RX = [(rid, re.compile(rx), re.compile(g) if g else None) for rid, rx, g in PUL_CHECKS]
OPEN = re.compile(r"[\"']0\.0\.0\.0/0[\"']|[\"']::/0[\"']|[\"']\*[\"'](?=[^\n]*(?:sourceAddressPrefix|source_address_prefix|SourceAddressPrefix))")
ADMIN_PORT = re.compile(r"(?i)(?:from_?port|to_?port|destination_?port_?range|port)\s*[:=]\s*(?:pulumi\.(?:Int|String)\(\s*)?[\"']?(22|3389|5985|5986)\b|"
                        r"protocol\s*[:=]\s*(?:pulumi\.String\(\s*)?[\"'](?:-1|all|\*)[\"']")


def pulumi_program_findings(text, rel, repo):
    out, seen = [], set()
    for rid, rx, guard in PUL_RX:
        if rid in seen or (guard and not guard.search(text)):
            continue
        m = next((x for x in rx.finditer(text) if not re.match(r"\s*(?:#|//|\*)", text[text.rfind("\n", 0, x.start()) + 1:x.start()])), None)
        if m:
            seen.add(rid)
            ln = text.count("\n", 0, m.start()) + 1
            out.append(_f(rid, rel, ln, repo, text.splitlines()[ln - 1].strip()))
    for m in OPEN.finditer(text):
        if re.match(r"\s*(?:#|//|\*)", text[text.rfind("\n", 0, m.start()) + 1:m.start()]):
            continue
        win = text[max(0, m.start() - 500):m.end() + 300]
        if re.search(r"(?i)ingress|inbound|security_?rule|SecurityRule|firewall", win):
            p = ADMIN_PORT.search(win)
            if p:
                ln = text.count("\n", 0, m.start()) + 1
                out.append(_f("NM-PUL-003", rel, ln, repo, f"0.0.0.0/0 · {p.group(0).strip()}",
                              severity="critical" if "-1" in p.group(0) or "all" in p.group(0).lower() else "high"))
                break
    return out


def pulumi_stack_findings(text, rel, repo):
    out = []
    docs = _load(text) or []
    cfg = (docs[0] or {}).get("config") if docs and isinstance(docs[0], dict) else None
    if not isinstance(cfg, dict):
        return out
    for k, v in cfg.items():
        if isinstance(v, dict) and "secure" in v:
            continue
        val = v.get("value") if isinstance(v, dict) else v
        if isinstance(val, (str, int)) and SECRET_KEY.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(k).split(":")[-1])) and not PLACEHOLDER.match(str(val).strip()) \
                and len(str(val)) >= 6:
            out.append(_f("NM-PUL-001", rel, _line(text, str(k)), repo, f"{k} = {str(val)[:3]}…"))
    return out


# --------------------------------------------------------------------------- entry point
def scan(root: str, repo: str) -> list[dict]:
    out = []
    pulumi_dirs = set()
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        if "Pulumi.yaml" in files or "Pulumi.yml" in files:
            pulumi_dirs.add(d)
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        in_pulumi = any(d == p or d.startswith(p + os.sep) for p in pulumi_dirs)
        for fn in files:
            p = os.path.join(d, fn)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            low = fn.lower()
            ext = os.path.splitext(low)[1]
            if not (ext in (".yml", ".yaml", ".cfg", ".ini") or (in_pulumi and ext in (".ts", ".js", ".py", ".go", ".cs"))
                    or low in ("hosts", "inventory")):
                continue
            try:
                if os.path.getsize(p) > MAX:
                    continue
                text = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            if low == "ansible.cfg" or (low.endswith((".cfg", ".ini")) and "[defaults]" in text):
                out += ansible_cfg_findings(text, rel, repo)
            elif in_pulumi and re.fullmatch(r"pulumi\.[\w.-]+\.ya?ml", low):
                out += pulumi_stack_findings(text, rel, repo)
            elif in_pulumi and (ext in (".ts", ".js", ".py", ".go", ".cs") or low in ("pulumi.yaml", "pulumi.yml", "main.yaml")) \
                    and PUL_IMPORT.search(text):
                out += pulumi_program_findings(text, rel, repo)
            elif ext in (".yml", ".yaml") and is_ansible(rel, text):
                out += scan_ansible_file(text, rel, repo)
            elif low in ("hosts", "inventory") and "StrictHostKeyChecking=no" in text:
                out.append(_f("NM-ANS-006", rel, _line(text, "StrictHostKeyChecking=no"), repo, "StrictHostKeyChecking=no"))
    return out


def applicable(root: str) -> dict:
    found = {"ansible": False, "pulumi": False}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        if "Pulumi.yaml" in files or "Pulumi.yml" in files:
            found["pulumi"] = True
        if "ansible.cfg" in files or "site.yml" in files or ANSIBLE_DIRS.search(os.path.relpath(d, root).replace(os.sep, "/") + "/"):
            found["ansible"] = True
    return found

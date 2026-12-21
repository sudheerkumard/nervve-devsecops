# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""What a scan actually assessed.

A domain counts as *assessed* only when the repository contains something that domain applies to (source files for
SAST, manifests for SCA, pipeline files for CI/CD...) and at least one engine for it ran. Reports and dashboards show
assessed domains only, with the tools, their versions, the files examined and any tool that failed — never a green
tick for an area that was not examined.
"""
import fnmatch
import os
import re
import shutil
import subprocess
from functools import lru_cache

SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "vendor", ".tox", ".pytest_cache",
        ".mypy_cache", "target", "bin", "obj", ".gradle", ".idea", ".next", "coverage", "site-packages"}

LANG_EXT = {
    "Python": (".py",), "JavaScript": (".js", ".jsx", ".mjs", ".cjs"), "TypeScript": (".ts", ".tsx"),
    "Java": (".java",), "Kotlin": (".kt", ".kts"), "Go": (".go",), "C#": (".cs",), "PHP": (".php",),
    "Ruby": (".rb",), "Scala": (".scala",), "Rust": (".rs",), "C/C++": (".c", ".cc", ".cpp", ".h", ".hpp"),
    "Swift": (".swift",), "Shell": (".sh", ".bash"),
    "Visual Basic": (".vb", ".vbs", ".bas", ".cls", ".frm"), "ColdFusion": (".cfm", ".cfc", ".cfml"),
    "COBOL": (".cbl", ".cob", ".cobol", ".cpy"), "Delphi": (".pas", ".dpr", ".dpk", ".pp"),
    "RPG": (".rpgle", ".sqlrpgle", ".rpg", ".rpgleinc", ".rpgmod"), "JSP": (".jsp", ".jspx", ".jspf"),
}
# languages the bundled RAT Flea taint rule pack covers (engine/myelin_engine/rules/sast)
DEEP_SAST = {"Python", "JavaScript", "TypeScript", "Java", "Go", "C#", "PHP", "Ruby", "Kotlin", "Swift", "Scala", "Rust",
             "C/C++", "Shell", "Visual Basic", "ColdFusion", "COBOL", "Delphi", "RPG", "JSP"}
# languages the built-in pattern rules cover
PATTERN_SAST = {"Python", "JavaScript", "TypeScript", "Java", "Kotlin", "Go", "C#", "PHP", "Ruby"}

MANIFESTS = ("requirements*.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "pdm.lock", "pyproject.toml", "setup.py", "uv.lock",
             "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
             "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "go.mod", "go.sum", "Cargo.toml",
             "Cargo.lock", "Gemfile", "Gemfile.lock", "composer.json", "composer.lock", "*.csproj", "packages.config",
             "packages.lock.json", "Directory.Packages.props", "mix.exs", "mix.lock", "pubspec.yaml", "Podfile.lock")
IAC_FILES = ("Dockerfile", "Dockerfile.*", "*.dockerfile", "*.tf", "*.tfvars", "*.bicep", "Chart.yaml",
             "docker-compose*.yml", "docker-compose*.yaml", "compose.yml", "compose.yaml", "*.template.json",
             "kustomization.yaml", "kustomization.yml", "serverless.yml", "*.cfn.yaml", "*.cfn.json")
MOBILE_FILES = ("*.apk", "*.aab", "*.ipa", "AndroidManifest.xml", "Info.plist", "*.swift", "*.dart", "pubspec.yaml", "Podfile",
                "firestore.rules", "database.rules.json", "storage.rules")
PII_MODEL = re.compile(r"(?i)(^|/)(models?|entit(?:y|ies)|schemas?|dto|migrations?)(/|\.py$)|schema\.prisma$|openapi|swagger")
ANSIBLE_PATH = re.compile(r"(^|/)(roles/[^/]+/tasks|playbooks?|group_vars|host_vars)/[^/]+\.ya?ml$|(^|/)(site|playbook)\.ya?ml$")
K8S_HINT = re.compile(r"^\s*(apiVersion:\s*\S+|kind:\s*(Deployment|Pod|Service|Ingress|StatefulSet|DaemonSet|CronJob|Job|"
                      r"Role|ClusterRole|RoleBinding|ClusterRoleBinding|NetworkPolicy|ConfigMap|Secret|Application|"
                      r"Kustomization|HelmRelease))", re.M)
PIPELINES = (".github/workflows/*.yml", ".github/workflows/*.yaml", ".gitlab-ci.yml", "azure-pipelines*.yml",
             "Jenkinsfile", "bitbucket-pipelines.yml", ".circleci/config.yml", ".drone.yml", "buildspec.yml",
             "cloudbuild.yaml", ".travis.yml", "argocd/*.yaml", "flux-system/*.yaml")
AI_HINT = re.compile(r"\b(openai|anthropic|langchain|llama_index|transformers|huggingface_hub|vertexai|bedrock|"
                     r"ollama|mcp|semantic_kernel|autogen|crewai)\b", re.I)
AI_FILES = ("*.gguf", "*.safetensors", "*.onnx", "*.pt", "*.ckpt", "mcp.json", ".mcp.json", "*.prompt", "*.prompty",
            "AGENTS.md", "CLAUDE.md", ".cursorrules")


def inventory(root: str) -> dict:
    """Count what is in the repository, per domain (cheap walk; no file over 1 MB is read)."""
    from . import vendored
    inv = {"files": 0, "languages": {}, "manifests": [], "iac": [], "pipelines": [], "ai": [], "mobile": [], "data": [],
           "vendored": sorted(vendored.paths(root)), "skipped_code": vendored.summary(root)}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP and not d.startswith(".") or d in (".github", ".circleci", ".gitlab")]
        rel_dir = os.path.relpath(dirpath, root)
        for fn in filenames:
            rel = os.path.normpath(os.path.join(rel_dir, fn)).replace(os.sep, "/")
            inv["files"] += 1
            ext = os.path.splitext(fn)[1].lower()
            for lang, exts in LANG_EXT.items():
                if ext in exts:
                    inv["languages"][lang] = inv["languages"].get(lang, 0) + 1
                    break
            if any(fnmatch.fnmatch(fn, m) for m in MANIFESTS):
                inv["manifests"].append(rel)
            if any(fnmatch.fnmatch(fn, m) for m in MOBILE_FILES) and len(inv["mobile"]) < 500:
                inv["mobile"].append(rel)
            if (ext in (".sql", ".proto", ".prisma", ".graphql", ".csv") or PII_MODEL.search(rel)) and len(inv["data"]) < 500:
                inv["data"].append(rel)
            if any(fnmatch.fnmatch(fn, m) for m in IAC_FILES) or fn == "ansible.cfg" or fnmatch.fnmatch(fn, "Pulumi*.yaml") \
                    or ANSIBLE_PATH.search(rel):
                inv["iac"].append(rel)
            elif ext in (".yml", ".yaml", ".json") and _looks_k8s(os.path.join(dirpath, fn), ext):
                inv["iac"].append(rel)
            if any(fnmatch.fnmatch(rel, p) for p in PIPELINES):
                inv["pipelines"].append(rel)
            if any(fnmatch.fnmatch(fn, m) for m in AI_FILES):
                inv["ai"].append(rel)
            elif ext in (".py", ".js", ".ts", ".mjs") and len(inv["ai"]) < 200 and _mentions_ai(os.path.join(dirpath, fn)):
                inv["ai"].append(rel)
    return inv


def _looks_k8s(path, ext):
    if ext == ".json":
        return False
    try:
        if os.path.getsize(path) > 1_000_000:
            return False
        with open(path, encoding="utf-8", errors="ignore") as fh:
            head = fh.read(4000)
        return bool(K8S_HINT.search(head)) and "kind:" in head
    except OSError:
        return False


def _mentions_ai(path):
    try:
        if os.path.getsize(path) > 500_000:
            return False
        with open(path, encoding="utf-8", errors="ignore") as fh:
            head = fh.read(6000)
        return bool(re.search(r"^\s*(import|from)\s+(openai|anthropic|langchain|llama_index|transformers|mcp)\b|"
                              r"require\(['\"](openai|@anthropic-ai/sdk|langchain|@modelcontextprotocol/sdk)['\"]\)|"
                              r"from ['\"](openai|@anthropic-ai/sdk|langchain|@modelcontextprotocol/sdk)", head, re.M))
    except OSError:
        return False


@lru_cache(maxsize=None)
def tool_version(tool: str) -> str:
    """Installed version of an external scanner ('' when it is not installed)."""
    exe = shutil.which(tool)
    if not exe:
        return ""
    argv = {"gitleaks": [exe, "version"], "checkov": [exe, "--version"], "trivy": [exe, "--version"],
            "bandit": [exe, "--version"], "opengrep": [exe, "--version"], "semgrep": [exe, "--version"]}.get(tool, [exe, "--version"])
    try:
        from .orchestrator import _tool_env
        out = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=_tool_env()).stdout
    except (OSError, subprocess.SubprocessError):
        return "installed"
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", out or "")
    return m.group(1) if m else "installed"


def build(inv: dict, engines: list[str], tools_used: list[str], findings: list[dict], components: int,
          intel: dict | None = None, deep_rules: int = 0, *, run_info: dict | None = None,
          detected: list[dict] | None = None, use_external: bool = True) -> dict:
    """Per-domain record: assessed or not, why, what was examined, which tools ran, and errors."""
    detected = findings if detected is None else detected
    run_info = run_info or {}
    intel = intel or {}
    errors = {}
    for f in detected:
        if f.get("engine") == "meta" and str(f.get("rule_id", "")).startswith("tool-error:"):
            errors[f["rule_id"].split(":", 1)[1]] = f.get("title", "")
    found_domains = {f.get("engine") for f in detected}
    counts = {}
    for f in findings:
        if f.get("engine") != "meta":
            counts[f.get("engine")] = counts.get(f.get("engine"), 0) + 1
    langs = inv.get("languages") or {}
    deep_langs = sorted(lang for lang in langs if lang in DEEP_SAST)
    pattern_langs = sorted(lang for lang in langs if lang in PATTERN_SAST)

    def tools_for(applicable_tools):
        names = []
        for t in applicable_tools:
            if t.startswith(("RAT Flea", "OSV")):
                names.append({"name": t, "version": ""})
            elif t in tools_used:
                names.append({"name": t, "version": tool_version(t), "error": errors.get(t), **run_info.get(t, {})})
        return names

    cov = {}
    # SAST
    deep_tools = [t for t in ("opengrep", "semgrep") if t in tools_used]
    deep_ran = [t for t in deep_tools if t not in errors and run_info.get(t, {}).get("scanned_files") != 0]
    sast_tools = (["RAT Flea pattern rules"] if pattern_langs else []) + deep_tools
    if "Python" in langs and "bandit" in tools_used:
        sast_tools.append("bandit")
    unsupported = sorted(lang for lang in langs if lang not in PATTERN_SAST and lang not in DEEP_SAST)
    depth = ["Pattern rules for " + ", ".join(pattern_langs)] if pattern_langs else []
    for tool in deep_ran:
        files = run_info.get(tool, {}).get("scanned_files")
        depth.append(f"Data-flow (taint) analysis with {tool}" + (f" on {files} file{'s' if files != 1 else ''}" if files is not None else ""))
    limitations = []
    if deep_langs and not deep_ran:
        why = ("external scanners disabled" if not use_external else "check the scanner errors or exclusions" if deep_tools
               else "Opengrep or Semgrep was not available")
        limitations.append(f"Data-flow analysis did not complete: {why}.")
    if unsupported:
        limitations.append("Bundled rules do not cover: " + ", ".join(unsupported) + ".")
    skipped = inv.get("skipped_code") or {}
    parts = [f"{skipped[k]} {label} file(s)" for k, label in (("third_party", "third-party library"), ("generated", "generated"))
             if skipped.get(k)]
    if parts:
        limitations.append(" and ".join(parts) + " were left out of code analysis (for example "
                           + ", ".join(skipped.get("examples") or []) + "); secrets detection still read them.")
    cov["sast"] = {"applicable": bool(langs), "assessed": "sast" in engines and bool(pattern_langs or deep_ran),
                   "examined": f"{sum(langs.values())} source files detected: " + ", ".join(f"{k} ({v})" for k, v in sorted(langs.items())) if langs else "",
                   "depth": "; ".join(depth), "not_covered": unsupported,
                   "limitations": limitations, "rules": deep_rules if deep_ran else 0, "tools": tools_for(sast_tools)}
    # An advisory engine may find dependencies outside the built-in manifest inventory.
    has_deps = components > 0
    sca_tools = (["RAT Flea bundled advisories"] if has_deps else [])
    sca_tools.extend(t for t in ("OSV", "OSV offline export") if t in intel.get("sources", []))
    sca_tools += [t for t in ("trivy", "grype") if t in tools_used
                                               and (t != "trivy" or "sca" in run_info.get(t, {}).get("domains", ["sca"]))]
    # no OSV (online or offline export) means only the small advisory set shipped with the product was used
    thin = has_deps and not ({"OSV", "OSV offline export"} & set(intel.get("sources", [])))
    cov["sca"] = {"applicable": has_deps, "assessed": "sca" in engines and has_deps, "thin_data": thin,
                  "examined": f"{components} components inventoried from {len(inv.get('manifests') or [])} manifest/lock files" if has_deps else "",
                  "depth": "Known vulnerabilities (CVE/GHSA/OSV) with available CVSS, EPSS, CISA KEV and function-level reachability",
                  "tools": tools_for(sca_tools), "errors": intel.get("errors") or [],
                  "limitations": (["Only the small advisory set shipped with the product was used, so most known vulnerabilities in these "
                                   "dependencies were not checked. Allow access to OSV, or download the advisory export on a connected "
                                   "machine (myelin advisories download DIR) and set MYELIN_OSV_EXPORT_DIR."] if thin else [])
                  + ["Coverage is limited to discovered dependencies and available advisory sources."]}
    cov["license"] = {"applicable": components > 0, "assessed": "license" in engines and components > 0,
                      "examined": f"{components} components" if components else "", "depth": "Licence of every component against the policy",
                      "tools": [{"name": "RAT Flea licence policy", "version": ""}]}
    cov["supply"] = {"applicable": components > 0, "assessed": "supply" in engines and components > 0,
                     "examined": f"{components} components" if components else "",
                     "depth": "Known-malicious and typosquatted packages, install scripts, dependency confusion",
                     "tools": [{"name": "RAT Flea supply-chain rules", "version": ""}]}
    # Secrets: every repository has files
    sec_tools = ["RAT Flea secret rules"] + [t for t in ("myelin-history", "gitleaks", "trivy") if t in tools_used
                                                 and (t != "trivy" or "secrets" in run_info.get(t, {}).get("domains", ["secrets"]))]
    cov["secrets"] = {"applicable": inv.get("files", 0) > 0, "assessed": "secrets" in engines and inv.get("files", 0) > 0,
                      "examined": f"{inv.get('files', 0)} files" + (" and git history" if inv.get("git_history") and not errors.get("gitleaks") and not errors.get("myelin-history") else ""),
                      "depth": "Credentials, keys and tokens, with high-entropy and provider-format detection",
                      "tools": tools_for(sec_tools)}
    iac_tools = ["RAT Flea IaC rules"] + [t for t in ("checkov", "trivy") if t in tools_used
                                               and (t != "trivy" or "iac" in run_info.get(t, {}).get("domains", ["iac"]))]
    cov["iac"] = {"applicable": bool(inv.get("iac")), "assessed": "iac" in engines and bool(inv.get("iac")),
                  "examined": f"{len(inv.get('iac') or [])} files (Dockerfile, Kubernetes, Helm, Terraform, Bicep, Compose, Ansible, Pulumi)" if inv.get("iac") else "",
                  "depth": "Misconfiguration against CIS and cloud-provider baselines", "tools": tools_for(iac_tools)}
    cov["cicd"] = {"applicable": bool(inv.get("pipelines")), "assessed": "cicd" in engines and bool(inv.get("pipelines")),
                   "examined": f"{len(inv.get('pipelines') or [])} pipeline definitions" if inv.get("pipelines") else "",
                   "depth": "OWASP Top 10 CI/CD Security Risks", "tools": [{"name": "RAT Flea pipeline rules", "version": ""}]}
    cov["aibom"] = {"applicable": bool(inv.get("ai")), "assessed": "aibom" in engines and bool(inv.get("ai")),
                    "examined": f"{len(inv.get('ai') or [])} files using models, agents or MCP" if inv.get("ai") else "",
                    "depth": "OWASP Top 10 for LLM Applications", "tools": [{"name": "RAT Flea AI-BOM rules", "version": ""}]}
    cov["mobile"] = {"applicable": bool(inv.get("mobile")), "assessed": "mobile" in engines and bool(inv.get("mobile")),
                     "examined": f"{len(inv.get('mobile') or [])} mobile files (source, build files, manifests, APK/AAB/IPA)"
                     if inv.get("mobile") else "",
                     "depth": "OWASP MASVS v2 and Mobile Top 10 (2024): storage, crypto, auth, network, platform, code, resilience",
                     "tools": [{"name": "RAT Flea mobile rules", "version": ""}]}
    has_code = bool(inv.get("languages")) or bool(inv.get("data"))
    cov["privacy"] = {"applicable": has_code, "assessed": "privacy" in engines and has_code,
                      "examined": (f"{sum((inv.get('languages') or {}).values())} source files and {len(inv.get('data') or [])} "
                                   "schema / model / data files") if has_code else "",
                      "depth": "Personal-data inventory, PII in logs, URLs, analytics and AI prompts, unencrypted identifiers, "
                               "committed personal data (GDPR, DPDP Act 2023, PCI DSS, HIPAA)",
                      "tools": [{"name": "RAT Flea privacy rules", "version": ""}]}
    for k, c in cov.items():
        if k in found_domains and k in engines:         # an engine found something, so the domain was examined
            c["applicable"] = c["assessed"] = True
            c.pop("reason", None)
            c["examined"] = c.get("examined") or "files with matching content"
        if k in ("sca", "license", "supply"):
            c["unresolved_inputs"] = bool(inv.get("manifests") and not components)
        c["findings"] = counts.get(k, 0) if c["assessed"] else 0
        if not c["applicable"]:
            c["reason"] = {"sast": "no source code",
                           "sca": ("dependency manifests found but no resolvable versions (commit a lock file)" if inv.get("manifests")
                                   else "no dependency manifests"), "license": "no third-party components",
                           "supply": "no third-party components", "iac": "no infrastructure-as-code files",
                           "cicd": "no pipeline definitions", "aibom": "no AI models, agents or MCP servers",
                           "mobile": "no Android, iOS, Flutter or React Native app", "privacy": "no source code or data schemas",
                           "secrets": "empty repository"}.get(k, "not applicable")
        elif not c["assessed"]:
            c["reason"] = "no applicable source language rules" if k == "sast" and k in engines else "engine not selected for this scan"
        tool_errors = [t["error"] for t in c["tools"] if t.get("error")]
        c["errors"] = sorted(set(c.get("errors", []) + tool_errors))
        partial = bool(c["errors"] or (k == "sast" and c.get("limitations")) or (k == "sca" and c.get("thin_data")))
        c["complete"] = c["assessed"] and not partial
        c["status"] = ("partial" if partial else "complete") if c["assessed"] else "not_assessed"
    return cov


DOMAIN_LABEL = {"sast": "Source code (SAST)", "sca": "Open-source dependencies (SCA)", "license": "Licences",
                "supply": "Supply-chain risks", "secrets": "Secrets", "iac": "Infrastructure as code",
                "cicd": "Pipelines (CI/CD)", "aibom": "AI components", "mobile": "Mobile apps", "privacy": "Personal data"}


def brief(cov: dict | None) -> dict:
    """Plain-language coverage for one scan: what was examined, what was only partly examined and why, what did not
    apply, and the kinds of testing no scan here performs. Stored with every scan and shown beside its results."""
    rows = []
    for k, c in (cov or {}).items():
        notes = [*(c.get("limitations") or []), *(c.get("errors") or [])]
        rows.append({"domain": k, "label": DOMAIN_LABEL.get(k, k), "status": c.get("status", "not_assessed"),
                     "examined": c.get("examined", ""), "reason": c.get("reason", ""), "notes": notes[:4],
                     "findings": c.get("findings", 0)})
    count = lambda st: sum(1 for r in rows if r["status"] == st)  # noqa: E731
    return {"rows": rows, "complete": count("complete"), "partial": count("partial"), "not_assessed": count("not_assessed"),
            "outside_scope": [{"type": t, "status": s, "detail": d} for t, s, _e, d in TESTING_MATRIX if s != "covered"]}


def assessed(cov: dict | None) -> list[str]:
    return [k for k, c in (cov or {}).items() if c.get("assessed")]


def completed(cov: dict) -> list[str]:
    return [k for k, c in cov.items() if c.get("complete")]


def reconciled(cov: dict, selected: list[str] | tuple[str, ...]) -> list[str]:
    """Areas where an absent finding can be retired. A removed input can also retire old findings."""
    return [k for k in selected if (c := cov.get(k)) and (c.get("complete") or (
        not c.get("applicable") and not c.get("errors") and not (
            k in ("sca", "license", "supply") and c.get("unresolved_inputs"))))]


# Every kind of application-security testing, what covers it, and what does not. One source for the documentation
# (docs/reference/testing-coverage.md is generated from this) and the console, so claims never run ahead of the product.
# status: "covered" | "partial" | "not_covered"
TESTING_MATRIX = [
    ("Static code analysis (SAST)", "covered", "sast",
     "Data-flow (taint) and pattern rules for 14 languages; SARIF import for anything else."),
    ("Software composition analysis (SCA)", "covered", "sca",
     "Direct and transitive dependencies from lock files, manifests and binaries; function-level reachability; VEX."),
    ("Secrets detection", "covered", "secrets",
     "Provider-format and entropy rules in code and configuration; git history (built in); optional live validation."),
    ("Infrastructure as Code", "covered", "iac",
     "Terraform, CloudFormation, ARM, Bicep, Kubernetes, Helm, Dockerfile, Compose, Ansible and Pulumi."),
    ("Container image scanning", "covered", "container", "OS and language packages, binaries, end of life and secrets in layers."),
    ("Dynamic testing (DAST)", "covered", "dast", "Transport, headers, authentication and active checks against the running app."),
    ("API security testing", "covered", "dast",
     "OpenAPI-driven testing including multi-user authorisation (object, property and function level)."),
    ("Mobile application security (MASVS)", "covered", "mobile",
     "Android, iOS, Flutter and React Native source, Gradle and Firebase rules, and built APK / AAB / IPA files."),
    ("Privacy and personal data", "covered", "privacy",
     "PII inventory, PII in logs, URLs, analytics and AI prompts, unencrypted identifiers, committed personal data."),
    ("AI, LLM and coding-agent security", "covered", "aibom",
     "OWASP LLM Top 10 and Agentic Top 10: prompts, models, tools, MCP servers and agent rule files."),
    ("CI pipeline security", "covered", "cicd", "OWASP Top 10 CI/CD risks across GitHub, GitLab, Azure DevOps, Jenkins and more."),
    ("Continuous delivery and GitOps", "covered", "cicd", "Argo CD and Flux configuration, approvals and release integrity."),
    ("Software supply-chain defence", "covered", "supply",
     "Malicious and look-alike packages, install-time behaviour, dependency confusion, release-age cooldowns."),
    ("Licence compliance", "covered", "license", "Declared and detected licences against policy, with conflicts and obligations."),
    ("SBOM and cryptography inventory", "covered", "sca", "CycloneDX and SPDX SBOMs; CycloneDX CBOM with post-quantum readiness."),
    ("End-of-life software", "covered", "sca", "Runtimes, frameworks, images, operating systems and platforms past support."),
    ("Binary, firmware and driver analysis", "covered", "sca", "Components and versions identified inside native binaries and firmware."),
    ("Repository posture", "covered", "cicd", "OpenSSF OSPS Baseline controls for the repository and its settings."),
    ("Cloud security posture (CSPM)", "covered", "cspm", "Azure, AWS and Google Cloud, live read-only or from an inventory export."),
    ("Kubernetes security posture (KSPM)", "covered", "kspm", "Pod Security Standards, RBAC, exposure and network isolation."),
    ("Cloud identities and entitlements (CIEM)", "covered", "ciem", "Admin and escalation rights, MFA, key age, dormant and external access."),
    ("Runtime workload detection", "partial", "runtime",
     "Ingests Falco and Tetragon detections and links them to code; it does not ship its own sensor."),
    ("Attack-path analysis", "covered", "paths", "Internet exposure to weakness to privilege or data, across code, cloud and runtime."),
    ("Mobile dynamic / runtime testing", "not_covered", None,
     "No on-device instrumentation (jailbreak/root detection bypass, runtime hooking). Static and binary analysis only."),
    ("Fuzz testing", "not_covered", None, "No coverage-guided fuzzing. Import results from your fuzzer as SARIF."),
    ("Interactive testing (IAST) and RASP", "not_covered", None, "No in-process agent. Use DAST plus reachability instead."),
    ("Business-logic testing", "partial", "dast",
     "Authorisation flaws between users are tested; workflow and business rules need manual testing."),
    ("Smart contracts", "not_covered", None, "No Solidity / Vyper analysis."),
    ("Other languages", "partial", "sast",
     "Dart and Objective-C get mobile rules only; Perl, Elixir, Lua, R and COBOL have no SAST rules (SARIF import works)."),
    ("Manual penetration testing and threat modelling", "not_covered", None,
     "Human-led activities; findings from them can be imported and tracked alongside scan results."),
]


def testing_matrix(engines_run=None) -> list[dict]:
    ran = set(engines_run or [])
    return [{"type": t, "status": s, "engine": e, "detail": d, **({"ran": e in ran} if engines_run is not None and e else {})}
            for t, s, e, d in TESTING_MATRIX]

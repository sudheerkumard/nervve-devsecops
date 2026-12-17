# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Nothing is dropped silently: every component in an SBOM, and every dependency a repository declares, gets a status.

Statuses
  scanned        matched against vulnerability, licence and end-of-life data (package URL, OS package or CPE)
  learned        had no package URL; identified from earlier scans (see learned.py) and then scanned
  container      a container image: end of life is checked from the tag; vulnerabilities need an image scan
  first-party    your own code or project: not matched against public vulnerability data
  unversioned    a package with no resolvable version: cannot be matched until a version is known
  unidentified   no package URL, no CPE, nothing learned: listed with the step that would make it scannable
"""
import os
import re

from . import eol, learned, resolve

OS_PURL = re.compile(r"^pkg:(deb|rpm|apk)/")
FIRST_PARTY_NAME = re.compile(r"^(project\s*\d+|\.|.*\(source project reference\)|.*source project reference.*)$", re.I)
SCANNED = ("scanned", "learned")


def _purl_parts(purl: str):
    m = re.match(r"pkg:([^/]+)/([^@?#]+)(?:@([^?#]+))?", purl or "")
    return (m.group(1), m.group(2), m.group(3) or "") if m else None


def _image_parts(c: dict):
    """(image name, tag) of a container component."""
    parts = _purl_parts(str(c.get("purl") or ""))
    if parts and parts[0] in ("docker", "oci"):
        name = parts[1]
        ver = parts[2]
    else:
        name, ver = str(c.get("name") or ""), str(c.get("version") or "")
    name = name.split("/")[-1] if name.startswith("library/") else name
    return name, ver


def classify(raw: dict, sbom_name: str) -> dict:
    """One inventory record for one raw SBOM component."""
    purl = str(raw.get("purl") or "")
    cpe = str(raw.get("cpe") or "")
    name = str(raw.get("name") or "")
    group = str(raw.get("group") or "")
    version = str(raw.get("version") or "")
    ctype = str(raw.get("type") or "")
    lic = ""
    for entry in raw.get("licenses") or []:
        lic = (entry.get("license") or {}).get("id") or (entry.get("license") or {}).get("name") or entry.get("expression") or ""
        if lic:
            break
    rec = {"sbom_file": sbom_name, "name": name, "group": group, "version": version, "type": ctype, "purl": purl,
           "cpe": cpe, "bom_ref": str(raw.get("bom-ref") or ""), "licence": lic, "ecosystem": "",
           "status": "", "reason": "", "next_step": "", "identified_by": ""}
    parts = _purl_parts(purl)
    if parts and parts[0] in ("docker", "oci") or ctype == "container":
        img, tag = _image_parts(raw)
        rec.update(ecosystem="container", name=img or name, version=tag or version, status="container",
                   reason="Container image. End of life is checked from the tag. Vulnerabilities inside an image need an image scan.",
                   next_step="Scan the image (image tar or registry scan) to cover its operating-system and language packages."
                             + ("" if tag and tag != "latest" else " Pin a version tag: 'latest' cannot be checked."))
        return rec
    if OS_PURL.match(purl):
        rec.update(ecosystem="os", status="scanned", reason="Operating-system package matched against distribution advisories.")
        return rec
    if resolve._purl_split(purl):
        rec.update(ecosystem=resolve._purl_split(purl)[0], status="scanned",
                   reason="Matched against vulnerability, licence and end-of-life data.")
        return rec
    if parts:                                           # a package URL of a type no matcher covers (generic, github, ...)
        rec.update(ecosystem=parts[0], status="unidentified",
                   reason=f"Package URL type '{parts[0]}' has no vulnerability matcher.",
                   next_step="Add a CPE, or use a pkg:npm, pkg:pypi, pkg:maven, pkg:nuget or other supported package URL.")
        return rec
    if cpe.startswith("cpe:2.3:"):
        rec.update(ecosystem="cpe", status="scanned", reason="Matched by CPE against NVD data.")
        return rec
    if ctype == "application" or FIRST_PARTY_NAME.match(name.strip()) or learned.is_first_party(name):
        rec.update(ecosystem="first-party", status="first-party",
                   reason="Your own application or project. It is not matched against public vulnerability data; its own code is covered by SAST.",
                   next_step="Run the code scan on that repository.")
        return rec
    hit = learned.identify(name) if name else None
    if hit and version:
        eco, how = hit
        rec.update(ecosystem=eco, status="learned", identified_by=how,
                   reason=f"No package URL in the SBOM. Identified as {eco} because it was {how}.",
                   next_step="Confirm the match, and ask the SBOM producer to include package URLs.")
        rec["purl"] = f"pkg:{learned.purl_type(eco)}/{name}@{version}"
        return rec
    rec.update(ecosystem="unknown", status="unidentified",
               reason="No package URL and no CPE, so it cannot be matched against vulnerability data."
                      + ("" if version else " No version either."),
               next_step="Regenerate the SBOM with package URLs, or map the name once: myelin sbom map "
                         f"\"{name}\" <ecosystem>.")
    return rec


def classify_all(raws: list[dict], sbom_name: str) -> list[dict]:
    return [classify(r, sbom_name) for r in raws if isinstance(r, dict)]


def learned_components(inventory: list[dict]) -> list[dict]:
    """Engine-shaped components for the inventory records identified by learning, so they get scanned."""
    out = []
    for r in inventory:
        if r["status"] != "learned":
            continue
        name = vulndb_norm(r["ecosystem"], r["name"])
        out.append({"ecosystem": r["ecosystem"], "name": name, "version": r["version"], "file": r["sbom_file"],
                    "scope": "required", "license": r.get("licence") or "unknown", "purl": r["purl"],
                    "identified_by": r["identified_by"], "source_sbom": r["sbom_file"],
                    "detection": f"identified by learning: {r['identified_by']}"})
    return out


def vulndb_norm(eco, name):
    from . import vulndb
    return vulndb.norm_name(eco, name)


def container_lifecycle(inventory: list[dict], repo: str) -> list[dict]:
    """End-of-life findings for the container images in an inventory."""
    out, seen = [], set()
    for r in inventory:
        if r["status"] != "container" or not r["version"]:
            continue
        for prod, ver in eol._image(r["name"], r["version"]):
            f = eol.finding(prod, ver, r["sbom_file"], None, repo, f"image {r['name']}:{r['version']}")
            if f and (prod, f["title"]) not in seen:
                seen.add((prod, f["title"]))
                out.append(f)
    return out


def summary(inventory: list[dict]) -> dict:
    by = {}
    for r in inventory:
        by[r["status"]] = by.get(r["status"], 0) + 1
    total = len(inventory)
    scanned = by.get("scanned", 0) + by.get("learned", 0)
    return {"total": total, "by_status": by, "scanned": scanned,
            "scanned_pct": round(100 * scanned / total, 1) if total else 0.0,
            "needs_attention": by.get("unidentified", 0) + by.get("unversioned", 0)}


# ------------------------------------------------------------------ what a repository declares
_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*([^\s]+)(?:\s+AS\s+(\S+))?", re.I | re.M)
_COPY_FROM = re.compile(r"^\s*(?:COPY|ADD)\s+--from=([^\s]+)", re.I | re.M)
_COMPOSE_IMAGE = re.compile(r"^\s*image:\s*[\"']?([^\s\"'#]+)", re.M)
_INSTALL = re.compile(r"\b(apt-get|apt|apk|yum|dnf|microdnf)\s+(?:-\S+\s+)*(install|add)\b([^&;|\n]*)", re.I)
_PIP = re.compile(r"\bpip3?\s+install\b([^&;|\n]*)", re.I)
_NPM_G = re.compile(r"\bnpm\s+(?:install|i)\s+(?:-g|--global)\b([^&;|\n]*)", re.I)
SKIP = {".git", "node_modules", ".venv", "venv", "vendor", "dist", "build", "target", "bin", "obj", ".gradle"}


def _split_image(ref: str):
    ref = ref.split("@")[0]
    if ":" in ref.rsplit("/", 1)[-1]:
        name, tag = ref.rsplit(":", 1)
    else:
        name, tag = ref, ""
    return name, tag


def _read(p):
    try:
        with open(p, encoding="utf-8", errors="ignore") as fh:
            return fh.read(600_000)
    except OSError:
        return ""


def _words(args: str):
    out = []
    for w in args.replace("\\\n", " ").split():
        if w.startswith("-") or w in ("&&", "||") or "$" in w or w.startswith(("/", "http", ".", "(")) or not re.match(r"^[\w@./:=+~-]+$", w):
            continue
        out.append(w)
    return out


def declared_extras(root: str, comps: list[dict]) -> list[dict]:
    """Components a repository declares that the package-manifest inventory does not list: container images,
    operating-system packages installed in Dockerfiles, pip and npm installs inside them, project references and
    packages with no version. Each record has a status as in the module docstring."""
    out = []
    known = {(c["ecosystem"], str(c["name"]).lower()) for c in comps}

    def add(kind, name, version, rel, status, reason, eco, purl="", next_step=""):
        out.append({"kind": kind, "name": name, "version": version or "", "file": rel, "status": status, "reason": reason,
                    "ecosystem": eco, "purl": purl, "next_step": next_step})

    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        for fn in files:
            low = fn.lower()
            p = os.path.join(d, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            if low in ("dockerfile", "containerfile") or low.endswith(".dockerfile") or low.startswith("dockerfile."):
                t = _read(p)
                stages = {m.group(2).lower() for m in _FROM.finditer(t) if m.group(2)}
                refs = [m.group(1) for m in _FROM.finditer(t)] + [m.group(1) for m in _COPY_FROM.finditer(t)]
                base = ""
                for ref in refs:
                    if ref.lower() in stages or ref.lower() == "scratch" or ref.isdigit() or "$" in ref:
                        continue
                    name, tag = _split_image(ref)
                    base = base or f"{name}:{tag}"
                    add("container-image", name, tag, rel, "container",
                        "Base or copied container image. End of life is checked from the tag; vulnerabilities need an image scan.",
                        "container", f"pkg:docker/{name}@{tag}" if tag else f"pkg:docker/{name}",
                        "" if tag and tag != "latest" else "Pin a version tag: 'latest' cannot be checked.")
                flat = t.replace("\\\n", " ")
                for m in _INSTALL.finditer(flat):
                    mgr = m.group(1).lower()
                    pkgs = _words(m.group(3))
                    eco = {"apt-get": "deb", "apt": "deb", "apk": "apk"}.get(mgr, "rpm")
                    for w in pkgs:
                        nm, _, ver = w.partition("=") if eco == "deb" else (w, "", "")
                        add("os-package", nm, ver, rel, "scanned" if ver else "unversioned",
                            f"Operating-system package installed by {mgr} in a Dockerfile." +
                            ("" if ver else " The version is whatever the repository holds at build time, so it cannot be matched to advisories from the source alone."),
                            "os", "", "" if ver else "Scan the built image, or pin the version, to cover this package.")
                for m in _PIP.finditer(flat):
                    for w in _words(m.group(1)):
                        nm, op, ver = re.match(r"^([\w.\-\[\]]+)(==)?(.*)$", w).groups()
                        if ("pypi", nm.lower()) in known:
                            continue
                        add("pip-install", nm, ver if op else "", rel, "scanned" if op else "unversioned",
                            "Python package installed by pip inside a Dockerfile." + ("" if op else " No version is pinned."),
                            "pypi", f"pkg:pypi/{nm}@{ver}" if op else "", "" if op else "Pin it with == so it can be matched.")
                for m in _NPM_G.finditer(flat):
                    for w in _words(m.group(1)):
                        nm, _, ver = w.rpartition("@") if "@" in w[1:] else (w, "", "")
                        add("npm-global", nm, ver, rel, "scanned" if ver else "unversioned",
                            "npm package installed globally inside a Dockerfile." + ("" if ver else " No version is pinned."),
                            "npm", f"pkg:npm/{nm}@{ver}" if ver else "", "" if ver else "Pin it with @version so it can be matched.")
            elif re.fullmatch(r"(docker-)?compose[\w.-]*\.ya?ml", low):
                for m in _COMPOSE_IMAGE.finditer(_read(p)):
                    if "$" in m.group(1):
                        continue
                    name, tag = _split_image(m.group(1))
                    add("container-image", name, tag, rel, "container",
                        "Container image run by Docker Compose. End of life is checked from the tag; vulnerabilities need an image scan.",
                        "container", f"pkg:docker/{name}@{tag}" if tag else f"pkg:docker/{name}",
                        "" if tag and tag != "latest" else "Pin a version tag: 'latest' cannot be checked.")
            elif low.endswith((".csproj", ".fsproj", ".vbproj")):
                t = _read(p)
                for m in re.finditer(r"<ProjectReference\s+Include=\"([^\"]+)\"", t):
                    nm = re.split(r"[\\/]", m.group(1))[-1].rsplit(".", 1)[0]
                    add("project-reference", nm, "", rel, "first-party", "A project in the same solution. Your own code.",
                        "first-party", "", "Covered by the code scan of its own repository.")
                for m in re.finditer(r"<Reference\s+Include=\"([^\",]+)", t):
                    add("assembly-reference", m.group(1).strip(), "", rel, "unidentified",
                        "A .NET assembly reference with no package: it may be a framework assembly or a copied library.",
                        "unknown", "", "Replace it with a PackageReference, or list the assembly in the SBOM with a package URL.")
                for m in re.finditer(r"<PackageReference\s+([^>]*?)/?>", t):
                    attrs = m.group(1)
                    inc = re.search(r"Include=\"([^\"]+)\"", attrs)
                    if inc and "Version" not in attrs and ("nuget", inc.group(1).lower()) not in known:
                        # the element form <Version> inside the tag is rare; central package management is the usual cause
                        add("unversioned-package", inc.group(1), "", rel, "unversioned",
                            "A NuGet package with no version in the project file and none found in Directory.Packages.props.",
                            "nuget", "", "Add the version, or check that Directory.Packages.props sits above this project.")
    seen, uniq = set(), []
    for r in out:
        k = (r["kind"], r["name"], r["version"], r["file"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


def pinned_components(extras: list[dict]) -> list[dict]:
    """Engine-shaped components for pip and npm installs with a pinned version inside Dockerfiles, so they are matched."""
    out = []
    for r in extras:
        if r["kind"] in ("pip-install", "npm-global") and r["status"] == "scanned" and r["version"]:
            out.append({"ecosystem": r["ecosystem"], "name": vulndb_norm(r["ecosystem"], r["name"]), "version": r["version"],
                        "file": r["file"], "scope": "required", "license": "unknown",
                        "purl": f"pkg:{r['ecosystem']}/{r['name']}@{r['version']}"})
    return out


def cdx_components(extras: list[dict]) -> list[dict]:
    """CycloneDX entries for declared extras not already listed as ordinary components."""
    out = []
    for r in extras:
        if r["kind"] in ("pip-install", "npm-global") and r["status"] == "scanned":
            continue
        ctype = {"container-image": "container", "project-reference": "application"}.get(r["kind"], "library")
        c = {"type": ctype, "bom-ref": f"extra:{r['kind']}:{r['name']}:{r['file']}", "name": r["name"],
             "properties": [{"name": "myelin:coverage-status", "value": r["status"]}, {"name": "myelin:declared-in", "value": r["file"]},
                            {"name": "myelin:kind", "value": r["kind"]}]}
        if r["version"]:
            c["version"] = r["version"]
        if r["purl"]:
            c["purl"] = r["purl"]
        out.append(c)
    return out

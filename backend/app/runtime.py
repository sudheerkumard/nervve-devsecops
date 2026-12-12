# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Runtime signal: which images are running, where, and whether they are reachable from outside.

The platform does not need an agent in the cluster. A scheduled job (scripts/runtime/collect.py) or any client sends the
output of `kubectl get deploy,sts,ds,cronjob,job,pod,svc,ing -A -o json` (or the simpler native format below) to
POST /api/v1/runtime/inventory. Each running workload is matched to a scanned repository and its findings are marked:

    running      the vulnerable code is in an image that is deployed now
    exposed      a Service of type LoadBalancer or NodePort, or an Ingress, routes traffic to it
    exploitable  running, exposed, and the finding is known to be exploited, likely to be, or critical/high

Only workload metadata is read: names, namespaces, images and labels. No secrets, environment values or pod logs.
"""
from datetime import datetime, timedelta, timezone

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
STALE_DAYS = 7          # an inventory older than this no longer counts as "running now"


class RuntimeSignalError(ValueError):
    pass


def image_name(ref: str) -> str:
    """registry.example.com/team/payments-api:1.4@sha256:ab.. -> payments-api"""
    ref = str(ref or "").split("@", 1)[0]
    ref = ref.rsplit("/", 1)[-1]
    return ref.split(":", 1)[0].lower()


def _pod_spec(item: dict) -> tuple[dict, dict]:
    spec = item.get("spec") or {}
    if item.get("kind") == "Pod":
        return spec, (item.get("metadata") or {}).get("labels") or {}
    if item.get("kind") == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    tpl = spec.get("template") or {}
    return tpl.get("spec") or {}, (tpl.get("metadata") or {}).get("labels") or {}


def parse_kubernetes(doc: dict) -> list[dict]:
    """Workloads (one per container image) from a kubectl JSON list. Exposure is derived from Services and Ingresses."""
    items = doc.get("items") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise RuntimeSignalError("expected the JSON output of kubectl get ... -o json (a List with items)")
    services, ingress_backends = [], set()
    for it in items:
        k, md, sp = it.get("kind"), it.get("metadata") or {}, it.get("spec") or {}
        if k == "Service" and sp.get("type") in ("LoadBalancer", "NodePort") and sp.get("selector"):
            services.append((md.get("namespace", "default"), md.get("name"), sp["selector"], sp["type"]))
        elif k == "Ingress":
            ns = md.get("namespace", "default")
            rules = [r for rule in sp.get("rules") or [] for r in ((rule.get("http") or {}).get("paths") or [])]
            for r in rules + ([{"backend": sp["defaultBackend"]}] if sp.get("defaultBackend") else []):
                svc = ((r.get("backend") or {}).get("service") or {}).get("name")
                if svc:
                    ingress_backends.add((ns, svc))
    exposed_selectors = [(ns, sel, "ingress" if (ns, name) in ingress_backends else t) for ns, name, sel, t in services]
    # services behind an ingress may be ClusterIP: include them too
    for it in items:
        md, sp = it.get("metadata") or {}, it.get("spec") or {}
        if it.get("kind") == "Service" and sp.get("selector") and (md.get("namespace", "default"), md.get("name")) in ingress_backends \
                and sp.get("type") not in ("LoadBalancer", "NodePort"):
            exposed_selectors.append((md.get("namespace", "default"), sp["selector"], "ingress"))
    out = []
    for it in items:
        if it.get("kind") not in WORKLOAD_KINDS:
            continue
        md = it.get("metadata") or {}
        ns = md.get("namespace", "default")
        pod, labels = _pod_spec(it)
        how = next((h for sns, sel, h in exposed_selectors if sns == ns and sel and all(labels.get(a) == b for a, b in sel.items())), None)
        owner = labels.get("rat-flea/repo") or labels.get("app.kubernetes.io/part-of") or ""
        for ct in (pod.get("containers") or []) + (pod.get("initContainers") or []):
            sc = ct.get("securityContext") or {}
            out.append({"namespace": ns, "kind": it["kind"], "name": md.get("name", ""), "image": ct.get("image", ""),
                        "replicas": (it.get("spec") or {}).get("replicas", 1) if it["kind"] in ("Deployment", "StatefulSet") else 1,
                        "exposed": bool(how), "exposure_path": how, "privileged": bool(sc.get("privileged")), "repo": owner})
    return out


def normalise(body: dict) -> dict:
    """{"cluster", "workloads": [...]} from either the native format or a kubectl JSON list."""
    cluster = str(body.get("cluster") or "default")[:80]
    if body.get("kubernetes") is not None:
        wl = parse_kubernetes(body["kubernetes"])
    else:
        wl = []
        for w in body.get("workloads") or []:
            if not w.get("image"):
                continue
            wl.append({"namespace": str(w.get("namespace") or "default")[:80], "kind": str(w.get("kind") or "Deployment")[:40],
                       "name": str(w.get("name") or "")[:120], "image": str(w["image"])[:300], "replicas": int(w.get("replicas") or 1),
                       "exposed": bool(w.get("exposed")), "exposure_path": w.get("exposure_path") or ("declared" if w.get("exposed") else None),
                       "privileged": bool(w.get("privileged")), "repo": str(w.get("repo") or "")[:120]})
    if not wl:
        raise RuntimeSignalError("no workloads with an image were found")
    return {"cluster": cluster, "updated": datetime.now(timezone.utc).isoformat(), "workloads": wl[:5000]}


def index(inventory: dict, repo_names: list[str], now=None) -> dict:
    """{repo_name: {"clusters": [...], "exposed": bool, "workloads": n, "images": [...]}} for fresh inventories."""
    now = now or datetime.now(timezone.utc)
    names = {r.lower(): r for r in repo_names}
    out: dict[str, dict] = {}
    for cluster, inv in (inventory or {}).items():
        try:
            if now - datetime.fromisoformat(inv["updated"]) > timedelta(days=STALE_DAYS):
                continue
        except (KeyError, ValueError):
            continue
        for w in inv.get("workloads") or []:
            repo = names.get((w.get("repo") or "").lower()) or names.get(image_name(w.get("image")))
            if not repo:
                continue
            r = out.setdefault(repo, {"clusters": [], "exposed": False, "privileged": False, "workloads": 0, "images": [], "paths": []})
            if cluster not in r["clusters"]:
                r["clusters"].append(cluster)
            r["workloads"] += 1
            r["exposed"] = r["exposed"] or bool(w.get("exposed"))
            r["privileged"] = r["privileged"] or bool(w.get("privileged"))
            if w.get("image") and w["image"] not in r["images"] and len(r["images"]) < 5:
                r["images"].append(w["image"])
            if w.get("exposure_path") and w["exposure_path"] not in r["paths"]:
                r["paths"].append(w["exposure_path"])
    return out


def _worth_it(f: dict) -> bool:
    if f.get("kev") or f.get("severity") in ("critical", "high"):
        return True
    try:
        return float(f.get("epss") or 0) >= 0.1
    except (TypeError, ValueError):
        return False


def annotate(findings: list[dict], idx: dict) -> list[dict]:
    """Add f["runtime"] = {"running", "exposed", "exploitable_here", "clusters", ...} to findings of deployed repositories.
    A finding in an exposed workload is also treated as internet-facing, which feeds the SSVC decision."""
    for f in findings:
        r = idx.get(f.get("repo"))
        if not r or f.get("engine") not in ("sca", "container", "sast", "supply", "iac", "secrets", "dast", "aibom"):
            continue
        # code-level findings in a repository that runs here are running too; IaC and CI/CD files describe, not run
        f["runtime"] = {"running": True, "exposed": r["exposed"], "privileged": r["privileged"], "clusters": r["clusters"],
                        "workloads": r["workloads"], "exposure_path": r["paths"][:2],
                        "exploitable_here": bool(r["exposed"] and _worth_it(f))}
        if r["exposed"] and f.get("exposure") != "internet":
            f["exposure"] = "internet"
            f["exposure_source"] = "runtime"
    return findings


def summary(idx: dict, findings: list[dict]) -> dict:
    open_ = [f for f in findings if f.get("status", "open") == "open" and f.get("runtime")]
    return {"repos_running": len(idx), "findings_running": len(open_),
            "findings_exploitable_here": sum(1 for f in open_ if f["runtime"]["exploitable_here"]),
            "exposed_repos": sum(1 for r in idx.values() if r["exposed"])}

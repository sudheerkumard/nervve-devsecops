# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# not derived from any third-party cloud security product.
"""Cloud security graph.

One typed graph over the whole estate — cloud accounts, clusters and the repositories that deploy to them — so a risk
can be read as a path, not a list. Nodes are the internet, accounts, workloads, identities, data stores, repositories
and the weaknesses on them; edges are the real relationships between them (exposes, runs the code of, has identity,
grants, reaches, has weakness, in account). On top of the graph:

  * toxic combinations — where internet exposure, an exploitable weakness and a privileged identity or reachable data
    store line up on one workload (the paths an attacker actually walks);
  * blast radius — everything one workload or identity can reach if it is compromised;
  * exposure — which data stores are reachable from the internet, and through what.

Every node and edge is built from collected inventory and recorded findings; nothing is inferred without evidence. The
graph is read-only analysis — it changes no finding, policy or resource.
"""
from __future__ import annotations

from datetime import datetime, timezone

from . import graph as G

NODE_TYPES = ("internet", "account", "workload", "identity", "datastore", "repo", "weakness")
EDGE_RELS = ("exposes", "in_account", "runs_code", "has_identity", "grants", "reaches", "has_weakness")


def _iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build(inventories: list[dict], findings: list[dict], repos: list[str]) -> dict:
    """Assemble the security graph from cloud/cluster inventories and findings."""
    repos_s = set(repos or [])
    open_f = [f for f in (findings or []) if f.get("status", "open") == "open"]
    by_repo, by_res = {}, {}
    for f in open_f:
        by_repo.setdefault(f.get("repo"), []).append(f)
        if f.get("file"):
            by_res.setdefault(f.get("file"), []).append(f)

    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    seen_edges: set = set()

    def node(nid, ntype, name, **props):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "type": ntype, "name": name, **props}
        return nid

    def edge(src, dst, rel, **props):
        k = (src, dst, rel)
        if src and dst and k not in seen_edges:
            seen_edges.add(k)
            edges.append({"from": src, "to": dst, "rel": rel, **props})

    net = node("internet", "internet", "Internet / external", exposure=True)

    for inv in inventories:
        acct = node(f"account:{inv['provider']}:{inv['account']}", "account", f"{inv['provider']}/{inv['account']}",
                    provider=inv["provider"])
        for w in G._workloads(inv, inventories, repos_s):
            res = w["res"]
            wid = node(res["id"], "workload", res["name"], kind=res["type"], provider=inv["provider"], account=inv["account"],
                       exposed=bool(w["exposure"]), exposure=w["exposure"][:4])
            edge(wid, acct, "in_account")
            if w["exposure"]:
                edge(net, wid, "exposes", how=w["exposure"][0])
            for link in w["links"]:
                rid = node(f"repo:{link['repo']}", "repo", link["repo"])
                edge(wid, rid, "runs_code", via=link.get("via"))
            # weaknesses on this workload (its own cspm/kspm findings, and critical/high in its linked repos)
            weak = [f for f in by_res.get(res["id"], []) if f.get("engine") in ("cspm", "kspm") and f.get("severity") in ("critical", "high")]
            for link in w["links"]:
                weak += [f for f in by_repo.get(link["repo"], []) if f.get("engine") in G.WEAK_ENGINES
                         and (f.get("severity") in ("critical", "high") or f.get("kev"))]
            for f in sorted({(f.get("id")): f for f in weak}.values(),
                            key=lambda f: (-int(bool(f.get("kev"))), -G.SEV_RANK.get(f.get("severity"), 0)))[:25]:
                fid = node(f"finding:{f.get('id')}", "weakness", f.get("title") or f.get("rule_id") or "weakness",
                           severity=f.get("severity"), kev=bool(f.get("kev")), engine=f.get("engine"))
                edge(wid, fid, "has_weakness")
            # identities and what they reach
            priv, grants, data, who = G._identity_impact(w["identities"], inventories)
            if w["identities"]:
                iname = w.get("display") or who or str(w["identities"][0])
                iid = node(f"identity:{inv['account']}:{iname}", "identity", iname, privilege=priv or "read", account=inv["account"])
                edge(wid, iid, "has_identity")
                if priv:
                    edge(iid, acct, "grants", privilege=priv)
                for d in data:
                    did = node(f"data:{d['id']}", "datastore", d["name"], kind=d.get("type"))
                    edge(iid, did, "reaches")

    toxic = _toxic(inventories, open_f, repos)
    return {"generated_at": _iso(), "nodes": list(nodes.values()), "edges": edges,
            "toxic_combinations": toxic, "stats": _stats(nodes, edges, toxic)}


def _toxic(inventories, findings, repos) -> list[dict]:
    """Toxic combinations are the attack paths where exposure + weakness + impact meet on one workload."""
    out = []
    for p in G.attack_paths(inventories, findings, repos):
        kinds = {s["kind"] for s in p["steps"]}
        out.append({"id": p["id"], "title": p["title"], "score": p["score"], "severity": p["severity"],
                    "workload": p["resource"]["id"], "provider": p["provider"], "account": p["account"],
                    "has_internet": "internet" in kinds, "has_weakness": "weakness" in kinds or "runtime" in kinds,
                    "has_privilege": "identity" in kinds, "reaches_data": "data" in kinds,
                    "weaknesses": p.get("weaknesses", []), "repos": [l["repo"] for l in p.get("links", [])],
                    "path": [s.get("label") for s in p["steps"]]})
    return out


def blast_radius(g: dict, node_id: str) -> dict:
    """Everything reachable from a node by following the graph forward (has_identity → grants/reaches). For a workload
    this is what an attacker gains by landing on it; for an identity, what that identity can touch."""
    by_src: dict[str, list] = {}
    for e in g["edges"]:
        by_src.setdefault(e["from"], []).append(e)
    nmap = {n["id"]: n for n in g["nodes"]}
    if node_id not in nmap:
        return {"node": node_id, "found": False}
    seen, frontier, datastores, accounts, identities = {node_id}, [node_id], set(), set(), set()
    while frontier:
        cur = frontier.pop()
        for e in by_src.get(cur, []):
            if e["rel"] not in ("has_identity", "grants", "reaches"):
                continue
            nxt = e["to"]
            t = nmap.get(nxt, {}).get("type")
            if t == "datastore":
                datastores.add(nxt)
            elif t == "account" and e["rel"] == "grants":
                accounts.add(nxt)
            elif t == "identity":
                identities.add(nxt)
            if nxt not in seen:
                seen.add(nxt)
                frontier.append(nxt)
    return {"node": node_id, "name": nmap[node_id]["name"], "type": nmap[node_id]["type"], "found": True,
            "datastores": [nmap[d]["name"] for d in datastores], "datastore_count": len(datastores),
            "accounts": [nmap[a]["name"] for a in accounts], "identities": [nmap[i]["name"] for i in identities],
            "reach": len(seen) - 1}


def exposure_to_data(g: dict) -> list[dict]:
    """Data stores reachable from the internet: a toxic combination whose workload also reaches a data store."""
    out = []
    for t in g["toxic_combinations"]:
        if t["has_internet"] and t["reaches_data"]:
            br = blast_radius(g, t["workload"])
            out.append({"toxic": t["id"], "workload": t["workload"], "severity": t["severity"],
                        "datastores": br.get("datastores", []), "path": t["path"]})
    return out


def _stats(nodes: dict, edges: list, toxic: list) -> dict:
    by_type = {t: 0 for t in NODE_TYPES}
    for n in nodes.values():
        by_type[n["type"]] = by_type.get(n["type"], 0) + 1
    by_rel = {r: 0 for r in EDGE_RELS}
    for e in edges:
        by_rel[e["rel"]] = by_rel.get(e["rel"], 0) + 1
    exposed = sum(1 for n in nodes.values() if n["type"] == "workload" and n.get("exposed"))
    admin = sum(1 for n in nodes.values() if n["type"] == "identity" and n.get("privilege") == "admin")
    return {"nodes": len(nodes), "edges": len(edges), "by_type": by_type, "by_rel": by_rel,
            "internet_exposed_workloads": exposed, "admin_identities": admin,
            "toxic_combinations": len(toxic), "critical_toxic": sum(1 for t in toxic if t["severity"] == "critical")}

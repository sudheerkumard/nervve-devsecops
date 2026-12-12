# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from app import runtime as RT
from app.main import app

c = TestClient(app)
H = {"X-API-Key": "nm_demo_9f2c41e7b8"}


def _kube():
    return {"kind": "List", "items": [
        {"kind": "Deployment", "metadata": {"name": "web", "namespace": "prod"},
         "spec": {"replicas": 3, "template": {"metadata": {"labels": {"app": "web"}},
                                              "spec": {"containers": [{"name": "w", "image": "reg.example.com/team/payments-web:1.4@sha256:ab"}]}}}},
        {"kind": "Deployment", "metadata": {"name": "worker", "namespace": "prod"},
         "spec": {"template": {"metadata": {"labels": {"app": "worker"}}, "spec": {"containers": [{"name": "w", "image": "reg/other-svc:2"}]}}}},
        {"kind": "Service", "metadata": {"name": "web", "namespace": "prod"}, "spec": {"type": "LoadBalancer", "selector": {"app": "web"}}},
        {"kind": "Secret", "metadata": {"name": "ignored"}, "data": {"x": "y"}},
    ]}


def test_parse_kubernetes_exposure_and_names():
    wl = RT.parse_kubernetes(_kube())
    web = next(w for w in wl if w["name"] == "web")
    assert web["exposed"] and web["exposure_path"] == "LoadBalancer" and web["replicas"] == 3
    assert not next(w for w in wl if w["name"] == "worker")["exposed"]
    assert RT.image_name("reg.example.com/team/payments-web:1.4@sha256:ab") == "payments-web"
    assert all("Secret" not in str(w) for w in wl)


def test_ingress_exposes_clusterip_service():
    doc = _kube()
    doc["items"][2]["spec"]["type"] = "ClusterIP"
    doc["items"].append({"kind": "Ingress", "metadata": {"name": "i", "namespace": "prod"},
                         "spec": {"rules": [{"http": {"paths": [{"backend": {"service": {"name": "web"}}}]}}]}})
    assert next(w for w in RT.parse_kubernetes(doc) if w["name"] == "web")["exposed"]


def test_annotate_marks_exploitable_here_and_feeds_exposure():
    idx = RT.index({"prod": RT.normalise({"cluster": "prod", "kubernetes": _kube()})}, ["payments-web", "other-svc", "unused"])
    assert set(idx) == {"payments-web", "other-svc"}
    fs = [{"repo": "payments-web", "engine": "sca", "severity": "high", "status": "open"},
          {"repo": "payments-web", "engine": "sca", "severity": "low", "status": "open"},
          {"repo": "other-svc", "engine": "sca", "severity": "critical", "status": "open"},
          {"repo": "unused", "engine": "sca", "severity": "critical", "status": "open"}]
    RT.annotate(fs, idx)
    assert fs[0]["runtime"]["exploitable_here"] and fs[0]["exposure"] == "internet"
    assert not fs[1]["runtime"]["exploitable_here"]            # running and exposed, but low and not likely exploited
    assert fs[2]["runtime"]["running"] and not fs[2]["runtime"]["exploitable_here"]   # running, not exposed
    assert "runtime" not in fs[3]


def test_stale_inventory_is_ignored():
    inv = RT.normalise({"cluster": "x", "workloads": [{"image": "r/payments-web:1"}]})
    inv["updated"] = "2020-01-01T00:00:00+00:00"
    assert RT.index({"x": inv}, ["payments-web"]) == {}


def test_api_roundtrip_and_filter():
    r = c.post("/api/v1/runtime/inventory", headers=H, json={"cluster": "prod", "kubernetes": _kube()})
    assert r.status_code == 200 and "payments-web" in r.json()["matched_repositories"]
    ov = c.get("/api/v1/runtime", headers=H).json()
    assert ov["summary"]["repos_running"] >= 1 and ov["clusters"][0]["name"] == "prod"
    items = c.get("/api/findings", params={"repo": "payments-web", "limit": 500}, headers=H).json()["items"]
    assert items and all(f.get("runtime", {}).get("running") for f in items if f["engine"] == "sca")
    only = c.get("/api/findings", params={"running": "true", "limit": 500}, headers=H).json()
    assert all(f["runtime"]["exploitable_here"] for f in only["items"])
    assert c.post("/api/v1/runtime/inventory", headers=H, json={"cluster": "x", "workloads": []}).status_code == 422

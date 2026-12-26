# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The cloud security graph: one typed node/edge graph over the estate, with toxic combinations, blast radius and
internet-to-data exposure — all built from collected inventory and recorded findings."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from myelin_engine.cloud import security_graph as SG  # noqa: E402
from app import main  # noqa: E402
from test_cnapp import _inventories  # noqa: E402

REPOS = [r["name"] for r in main.DEMO.repos()]


def _graph():
    return SG.build(list(_inventories().values()), main.DEMO.findings(), REPOS)


def test_graph_has_every_node_type_and_well_formed_edges():
    g = _graph()
    ids = {n["id"] for n in g["nodes"]}
    types = {n["type"] for n in g["nodes"]}
    assert {"internet", "account", "workload", "identity", "datastore", "repo", "weakness"} <= types
    for e in g["edges"]:                                   # every edge connects real nodes with a known relationship
        assert e["from"] in ids and e["to"] in ids and e["rel"] in SG.EDGE_RELS
    assert g["stats"]["internet_exposed_workloads"] > 0


def test_toxic_combinations_are_grounded_in_workloads():
    g = _graph()
    ids = {n["id"] for n in g["nodes"]}
    assert g["toxic_combinations"] and g["stats"]["toxic_combinations"] == len(g["toxic_combinations"])
    assert any(t["severity"] == "critical" for t in g["toxic_combinations"])
    for t in g["toxic_combinations"]:
        assert t["workload"] in ids                        # points at a real workload node
    # the known internet→weakness→privilege→data path appears
    assert any("kyc-ocr-worker" in t["workload"] or "kyc-ocr-worker" in (t["title"] or "") for t in g["toxic_combinations"])


def test_blast_radius_follows_identity_to_data():
    g = _graph()
    tox = next(t for t in g["toxic_combinations"] if "kyc-ocr-worker" in (t["title"] or "") and t["reaches_data"])
    br = SG.blast_radius(g, tox["workload"])
    assert br["found"] and br["datastore_count"] >= 1 and br["datastores"]


def test_exposure_to_data_lists_internet_reachable_stores():
    g = _graph()
    exp = SG.exposure_to_data(g)
    assert exp and all(e["datastores"] for e in exp)


def test_blast_radius_unknown_node_is_safe():
    g = _graph()
    assert SG.blast_radius(g, "nope:does-not-exist")["found"] is False

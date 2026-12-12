# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""A customer instance (no demo data) starts empty: no sample repositories, findings or cloud accounts."""
import json
import os
import subprocess
import sys

BACKEND = os.path.join(os.path.dirname(__file__), "..")
CODE = """
import json, sys
sys.path.insert(0, ".")
from fastapi.testclient import TestClient
from app.main import app
c = TestClient(app); H = {"X-API-Key": "k_clean_start_1234"}
g = lambda p: c.get(p, headers=H).json()
print(json.dumps({"kpis": g("/api/summary")["kpis"], "repos": g("/api/repos"), "findings": g("/api/findings")["total"],
                  "graph": g("/api/supply-chain/graph")["data_source"]}))
"""


def test_customer_instance_starts_empty():
    env = {**os.environ, "MYELIN_SEED_DEMO_DATA": "false", "MYELIN_API_KEYS": "k_clean_start_1234", "MYELIN_OFFLINE": "1"}
    out = subprocess.run([sys.executable, "-c", CODE], cwd=BACKEND, env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-800:]
    d = json.loads(out.stdout.strip().splitlines()[-1])
    assert d["kpis"]["open_findings"] == 0 and d["kpis"]["repos"] == 0 and d["repos"] == [] and d["findings"] == 0
    assert d["graph"] == "tenant_database"

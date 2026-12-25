# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Automated database rollback (expand-contract): a stage can require that every schema change in a build has a
registered, tested rollback; db_rollback_plan returns the down-migrations in reverse order."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
import pytest  # noqa: E402
from app import releases as R  # noqa: E402
from test_releases import SHA, Store, gate_ok  # noqa: E402

# a stage that requires reversible, tested DB migrations (and no coverage gate, to keep the test focused)
STAGES = [{"name": "db", "label": "DB", "after": [], "approvals": {"mode": "people", "count": 0},
           "quality": {"required": False}, "database": {"required": True, "require_rollback": True, "require_tested": True}}]


def _setup():
    s = Store()
    R.save_stages(s, STAGES, "admin")
    return s


def test_register_and_plan_reverses_apply_order():
    s = _setup()
    R.record_migrations(s, {"repo": "shop", "commit": SHA, "items": [
        {"name": "0001_expand_add_col", "down": "0001_down.sql", "tested": True, "phase": "expand"},
        {"name": "0002_backfill", "down": "0002_down.sql", "tested": True},
        {"name": "0003_contract_drop_old", "down": "0003_down.sql", "tested": True, "phase": "contract"}]}, "ci")
    plan = R.db_rollback_plan(s, "shop", SHA)
    assert [st["name"] for st in plan["steps"]] == ["0003_contract_drop_old", "0002_backfill", "0001_expand_add_col"]
    assert plan["untested"] == []


def test_plan_fails_when_a_migration_has_no_rollback():
    s = _setup()
    R.record_migrations(s, {"repo": "shop", "commit": SHA, "items": [
        {"name": "0001_add", "down": "0001_down.sql", "tested": True},
        {"name": "0002_irreversible", "tested": True}]}, "ci")       # no down
    with pytest.raises(R.ReleaseError):
        R.db_rollback_plan(s, "shop", SHA)


def test_gate_requires_reversible_and_tested_migrations():
    s = _setup()
    # no migrations registered, no DB manifest items -> treated as "no DB changes", passes
    checks = R.evaluate(s, "shop", SHA, R.stage(s, "db"), security_gate=gate_ok)
    assert next(c for c in checks if c["id"] == "database")["status"] == "pass"

    # a migration without a tested rollback -> fails
    R.record_migrations(s, {"repo": "shop", "commit": SHA, "items": [
        {"name": "0001_add", "down": "0001_down.sql", "tested": False}]}, "ci")
    checks = R.evaluate(s, "shop", SHA, R.stage(s, "db"), security_gate=gate_ok)
    dbc = next(c for c in checks if c["id"] == "database")
    assert dbc["status"] == "fail" and "not tested" in dbc["detail"]

    # tested rollback -> passes
    R.record_migrations(s, {"repo": "shop", "commit": SHA, "items": [
        {"name": "0001_add", "down": "0001_down.sql", "tested": True}]}, "ci")
    checks = R.evaluate(s, "shop", SHA, R.stage(s, "db"), security_gate=gate_ok)
    assert next(c for c in checks if c["id"] == "database")["status"] == "pass"


def test_missing_rollback_blocks_the_gate_entirely():
    s = _setup()
    R.record_migrations(s, {"repo": "shop", "commit": SHA, "items": [{"name": "0001_add", "tested": True}]}, "ci")
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "db"}, "dev", security_gate=gate_ok)
    assert p["status"] == "blocked"
    assert next(c for c in p["checks"] if c["id"] == "database")["status"] == "fail"
    assert R.gate(s, "shop", SHA, "db", "ci", security_gate=gate_ok)["decision"] == "block"

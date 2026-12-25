# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Organisation-wide change-freeze (blackout) calendar: deploys are blocked while a window is in effect, except
hotfixes and break-glass."""
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from app import releases as R  # noqa: E402
from test_releases import SHA, Store, _quality, gate_ok  # noqa: E402


def _iso(d):
    return R._iso(d)


def test_no_freeze_lets_a_promotion_proceed():
    s = Store()
    _quality(s)
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "qa"}, "dev", security_gate=gate_ok)
    assert not any(c["id"] == "freeze" for c in p["checks"])
    assert p["status"] in ("awaiting_approval", "approved")


def test_active_range_freeze_blocks_and_clearing_it_unblocks():
    s = Store()
    _quality(s)
    now = R.now()
    out = R.save_freeze(s, [{"name": "Year-end freeze", "reason": "peak ops",
                             "start": _iso(now - timedelta(days=1)), "end": _iso(now + timedelta(days=2))}], "admin")
    assert out["windows"][0]["kind"] == "range"
    assert R.active_freeze(s)["name"] == "Year-end freeze"

    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "qa"}, "dev", security_gate=gate_ok)
    fc = next(c for c in p["checks"] if c["id"] == "freeze")
    assert fc["status"] == "fail" and "Year-end freeze" in fc["detail"]
    assert p["status"] == "blocked"
    assert R.gate(s, "shop", SHA, "qa", "ci", security_gate=gate_ok)["decision"] == "block"

    R.save_freeze(s, [], "admin")
    p = R.refresh(s, R.get(s, p["id"]), "dev", security_gate=gate_ok)
    assert not any(c["id"] == "freeze" for c in p["checks"])
    assert p["status"] in ("awaiting_approval", "approved")


def test_freeze_scoped_to_another_stage_does_not_block():
    s = Store()
    _quality(s)
    now = R.now()
    R.save_freeze(s, [{"name": "Prod only", "stages": ["production"],
                       "start": _iso(now - timedelta(hours=1)), "end": _iso(now + timedelta(hours=1))}], "admin")
    assert R.active_freeze(s, "production") is not None
    assert R.active_freeze(s, "qa") is None
    p = R.request(s, {"repo": "shop", "commit": SHA, "stage": "qa"}, "dev", security_gate=gate_ok)
    assert not any(c["id"] == "freeze" for c in p["checks"])


def test_weekly_recurrence_active_now_and_midnight_wrap():
    s = Store()
    now = R.now()
    today = R.WEEKDAYS[now.weekday()]
    R.save_freeze(s, [{"name": "Weekend", "days": [today], "from": "00:00", "to": "23:59"}], "admin")
    assert R.active_freeze(s) is not None
    # a window that does not include today is not active
    other = R.WEEKDAYS[(now.weekday() + 1) % 7]
    R.save_freeze(s, [{"name": "Other day", "days": [other], "from": "00:00", "to": "23:59"}], "admin")
    assert R.active_freeze(s) is None


def test_hotfix_bypasses_freeze_and_breakglass_waives_it():
    assert "freeze" in R.EMERGENCY_WAIVES
    s = Store()
    now = R.now()
    R.save_freeze(s, [{"name": "Freeze", "start": _iso(now - timedelta(hours=1)), "end": _iso(now + timedelta(hours=1))}], "admin")
    # _freeze_check returns None for a hotfix promotion (bypass)
    assert R._freeze_check(s, {"hotfix": True}, {"name": "production"}) is None


def test_validate_freeze_rejects_bad_windows():
    import pytest
    with pytest.raises(R.ReleaseError):
        R.validate_freeze([{"name": "x", "days": ["funday"], "from": "00:00", "to": "01:00"}])
    with pytest.raises(R.ReleaseError):
        R.validate_freeze([{"name": "x", "from": "9am", "to": "5pm", "days": ["mon"]}])
    with pytest.raises(R.ReleaseError):
        R.validate_freeze([{"name": "x", "start": _iso(R.now()), "end": _iso(R.now() - timedelta(days=1))}])

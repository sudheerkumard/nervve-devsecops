# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Rule reliability: counts become a bounded probability, local decisions weigh more, and the verdict follows."""
import json

import pytest

from myelin_engine import calibration, verify


@pytest.fixture
def shipped(monkeypatch):
    def put(rules):
        monkeypatch.setitem(calibration._CACHE, "shipped", rules)
    monkeypatch.delenv("MYELIN_RULE_FEEDBACK", raising=False)
    monkeypatch.delenv("MYELIN_CALIBRATION", raising=False)
    return put


def test_few_observations_keep_the_engine_prior(shipped):
    shipped({"R-1": [2, 1]})
    assert calibration.prior("R-1", 0.55) == (0.55, None)
    assert calibration.prior("R-unknown", 0.55) == (0.55, None)


def test_posterior_moves_toward_the_data_but_is_bounded(shipped):
    shipped({"good": [200, 0], "bad": [0, 200], "mixed": [50, 50]})
    good, ev = calibration.prior("good", 0.55)
    bad, _ = calibration.prior("bad", 0.55)
    mixed, _ = calibration.prior("mixed", 0.55)
    assert calibration.FLOOR <= bad < mixed < good <= calibration.CEIL
    assert good > 0.9 and bad < 0.1 and 0.45 < mixed < 0.55
    assert ev["true"] == 200 and ev["engine_prior"] == 0.55


def test_formula_is_the_beta_posterior_mean(shipped):
    shipped({"R": [30, 10]})
    p, _ = calibration.prior("R", 0.5)
    assert p == pytest.approx((calibration.N0 * 0.5 + 30) / (calibration.N0 + 40))


def test_local_decisions_weigh_more_than_benchmark_counts(shipped, tmp_path, monkeypatch):
    shipped({"R": [10, 0]})
    fb = tmp_path / "fb.json"
    monkeypatch.setenv("MYELIN_RULE_FEEDBACK", str(fb))
    before, _ = calibration.prior("R", 0.55)
    for _ in range(5):
        calibration.record("R", False)
    after, ev = calibration.prior("R", 0.55)
    assert json.load(open(fb))["R"] == [0, 5]
    assert after < before and ev["false"] == 5 * calibration.LOCAL_WEIGHT


def test_switch_off(shipped, monkeypatch):
    shipped({"R": [0, 500]})
    monkeypatch.setenv("MYELIN_CALIBRATION", "0")
    assert calibration.prior("R", 0.55) == (0.55, None)


def test_verdict_follows_the_measured_reliability(shipped):
    shipped({"noisy": [1, 80], "solid": [90, 2]})
    base = {"engine": "sast", "file": "app/views.py", "evidence": "run(x)"}
    noisy = verify.assess({**base, "rule_id": "noisy"})
    solid = verify.assess({**base, "rule_id": "solid"})
    plain = verify.assess({**base, "rule_id": "other"})
    assert noisy["verdict"] == "likely_false_positive" and solid["verdict"] == "likely" and plain["verdict"] == "needs_review"
    assert noisy["checks"][0]["effect"] == "sets" and "labelled cases" in noisy["checks"][0]["check"]
    assert noisy["confidence"] < plain["confidence"] < solid["confidence"]


def test_a_low_rule_never_overrides_proof(shipped):
    shipped({"noisy": [0, 300]})
    v = verify.assess({"engine": "sast", "rule_id": "noisy", "file": "a.py", "malicious": True, "advisory": "x"})
    assert v["proven"] and v["verdict"] == "confirmed"


def test_shipped_file_is_valid():
    calibration._CACHE["shipped"] = None
    rules = calibration._shipped()
    assert all(isinstance(v, list) and len(v) == 2 and all(isinstance(n, int) and n >= 0 for n in v) for v in rules.values())


def test_log_odds_combination_and_expected_false():
    from myelin_engine import verify
    mid, high = verify._shift(0.5, 0.25), verify._shift(0.95, 0.25)
    assert mid > 0.5 and high > 0.95 and (mid - 0.5) > (high - 0.95)          # same evidence moves a sure finding less
    assert verify._shift(0.99, 5) < 1 and verify._shift(0.01, -5) > 0          # never leaves (0, 1)
    assert abs(verify._shift(0.6, 0.2) - 0.78) < 0.02                           # near the centre it matches the old weights
    rows = verify.expected_false_positives([{"confidence": 0.9}, {"confidence": 0.8}, {"confidence": 0.2}, {"engine": "meta", "confidence": 0.1}])
    got = {r["band"]: r for r in rows}
    assert got["0.85-1.00"]["findings"] == 1 and got["below 0.40"]["expected_false"] == 0.8
    assert sum(r["findings"] for r in rows) == 3                                # meta findings are not counted

"""Regression tests for the December 2026 code-review fixes."""
import time

import pytest

from app import siem
from app.auth import local


@pytest.mark.parametrize("url", ["https://127.0.0.1:8443/x", "https://169.254.169.254/latest",
                                 "https://10.0.0.5/hook", "https://localhost/x"])
def test_siem_refuses_internal_addresses(url, monkeypatch):
    monkeypatch.setattr(siem, "TRANSPORT", None)
    monkeypatch.delenv("MYELIN_ITSM_ALLOW_PRIVATE", raising=False)
    with pytest.raises(siem.SiemError):
        siem._https(url, "url")


def test_siem_internal_allowed_with_opt_in(monkeypatch):
    monkeypatch.setattr(siem, "TRANSPORT", None)
    monkeypatch.setenv("MYELIN_ITSM_ALLOW_PRIVATE", "1")
    assert siem._https("https://10.0.0.5/hook", "url") == "https://10.0.0.5/hook"


def test_feedback_webhook_refuses_internal(monkeypatch):
    from app import developer_feedback as df
    monkeypatch.setattr(df, "TRANSPORT", None)
    monkeypatch.delenv("MYELIN_ITSM_ALLOW_PRIVATE", raising=False)
    r = df._send_webhook("https://169.254.169.254/x", {})
    assert r["sent"] is False and "internal" in r["reason"]


def test_connector_refuses_internal_api_url(monkeypatch):
    from app.connectors import github
    from app.connectors.base import ConnectorError
    monkeypatch.delenv("MYELIN_CONNECTOR_ALLOW_PRIVATE", raising=False)
    c = github.GitHubConnector({"organization": "o", "api_url": "https://127.0.0.1/api/v3"}, "vault://x")
    with pytest.raises(ConnectorError):
        _ = c.api


def test_totp_code_works_once():
    sec = local.new_totp_secret()
    code = local.totp_code(sec)
    assert local.verify_totp(sec, code) is True
    assert local.verify_totp(sec, code) is False
    assert local.verify_totp(sec, "000000") is False


def test_lockout_survives_key_flood():
    local.rate_reset()
    key = "login-account:victim@x.com:1.2.3.4"
    for _ in range(10):
        local.rate_allow(key, 10, 300)
    assert local.rate_allow(key, 10, 300) is False
    for i in range(5200):
        local.rate_allow(f"login-ip:{i}", 30, 300)
    assert local.rate_allow(key, 10, 300) is False
    local.rate_reset()


def test_unknown_account_costs_one_hash():
    t = time.perf_counter(); local.verify_password("x", local.DUMMY_HASH); one = time.perf_counter() - t
    assert one > 0.001            # a real PBKDF2 round, not an early return


def test_import_many_binds_each_repo_name():
    import inspect
    from app import main
    src = inspect.getsource(main)
    assert "decide=lambda fs, repo_name=src[" in src


def test_short_session_secret_refused(monkeypatch):
    import pytest as _pt
    from types import SimpleNamespace
    from app.auth.service import AuthService
    from app import secrets as sm
    monkeypatch.setenv("MYELIN_SESSION_SECRET", "short")
    monkeypatch.setenv("MYELIN_API_KEY_PEPPER", "p" * 48)
    sm.clear_cache()
    s = SimpleNamespace(database_url="postgresql://x", session_secret_ref="env://MYELIN_SESSION_SECRET",
                        api_key_pepper_ref="env://MYELIN_API_KEY_PEPPER", idp_config="")
    with _pt.raises(RuntimeError, match="at least 32"):
        AuthService(s)


def test_lockfiles_cover_declared_dependencies():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for src, lock in (("requirements.txt", "requirements.lock"), ("requirements-cloud.txt", "requirements-cloud.lock")):
        locked = {m.group(1).lower().replace("_", "-") for m in re.finditer(r"^([A-Za-z0-9_.-]+)==", (root / lock).read_text(), re.M)}
        text = (root / lock).read_text()
        assert "--hash=sha256:" in text
        for line in (root / src).read_text().splitlines():
            m = re.match(r"\s*([A-Za-z0-9_.-]+)", line)
            if m and not line.lstrip().startswith("#"):
                assert m.group(1).lower().replace("_", "-") in locked, f"{m.group(1)} missing from {lock}; regenerate it"


def test_triage_decision_teaches_rule_reliability(tmp_path, monkeypatch):
    from app import triage_memory as tm
    from myelin_engine import calibration
    fb = tmp_path / "fb.json"
    monkeypatch.setenv("MYELIN_RULE_FEEDBACK", str(fb))
    f = {"id": "F1", "rule_id": "NM-X-1", "severity": "medium"}
    assert tm.learn_reliability({"status": "open"}, f, "suppressed")
    assert tm.learn_reliability({"status": "open"}, {**f, "id": "F2"}, "fixed")
    assert not tm.learn_reliability({"status": "suppressed"}, f, "fixed")           # not the first decision
    assert not tm.learn_reliability({"status": "open"}, {**f, "severity": "critical"}, "suppressed")  # protected
    assert not tm.learn_reliability({"status": "open"}, f, "open")
    assert calibration.counts("NM-X-1") == (3.0, 3.0)                               # local counts weigh 3x

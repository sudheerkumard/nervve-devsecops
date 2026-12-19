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

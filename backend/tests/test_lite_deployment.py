# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Regression tests for the Light Core identity file and deployment contract."""
from pathlib import Path

import pytest
import yaml

from app.auth.oidc import load_idps

ROOT = Path(__file__).resolve().parents[2]
TARGET = "/etc/myelin/identity-providers.yaml"


@pytest.mark.parametrize("filename", ["docker-compose.lite.yml", "docker-compose.enterprise.yml"])
def test_identity_bind_never_creates_directory(filename):
    compose = yaml.safe_load((ROOT / filename).read_text(encoding="utf-8"))
    mounts = compose["services"]["myelin-api"]["volumes"]
    identity = [entry for entry in mounts if isinstance(entry, dict) and entry.get("target") == TARGET]
    assert len(identity) == 1
    assert identity[0]["type"] == "bind"
    assert identity[0]["read_only"] is True
    assert identity[0]["bind"]["create_host_path"] is False


def test_local_auth_is_explicit_and_https_is_loopback_only():
    compose = yaml.safe_load((ROOT / "docker-compose.lite.yml").read_text(encoding="utf-8"))
    api = compose["services"]["myelin-api"]
    edge = compose["services"]["edge-local"]
    assert api["environment"]["MYELIN_DEMO_OPEN"] == "false"
    assert api["environment"]["MYELIN_LOCAL_AUTH"] == "${MYELIN_LOCAL_AUTH:-1}"
    assert api["environment"]["MYELIN_IDP_CONFIG"] == TARGET
    assert api["ports"] == ["127.0.0.1:${MYELIN_LITE_API_PORT:-8080}:8080"]
    assert edge["profiles"] == ["local-https"]
    assert edge["ports"] == ["127.0.0.1:8445:8445"]
    assert load_idps(str(ROOT / "config/backend/identity-providers.lite-local.yaml")) == {}
    caddy = (ROOT / "deploy/compose/Caddyfile.lite").read_text(encoding="utf-8")
    assert "https://localhost:8445" in caddy and "tls internal" in caddy
    assert "reverse_proxy myelin-api:8080" in caddy


def test_invalid_idp_mounts_fail_with_actionable_error(tmp_path):
    folder = tmp_path / "identity-providers.yaml"
    folder.mkdir()
    with pytest.raises(ValueError, match="YAML file, not a directory or missing path"):
        load_idps(str(folder))
    with pytest.raises(ValueError, match="MYELIN_IDP_FILE"):
        load_idps(str(tmp_path / "missing.yaml"))


@pytest.mark.parametrize("yaml_text", ["providers: wrong", "- wrong"])
def test_malformed_config_fails_closed(tmp_path, yaml_text):
    config = tmp_path / "identity-providers.yaml"
    config.write_text(yaml_text, encoding="utf-8")
    with pytest.raises(ValueError, match="providers list"):
        load_idps(str(config))


def test_existing_oidc_config_still_loads():
    configured = load_idps(str(ROOT / "config/backend/identity-providers.yaml"))
    provider = configured["https://auth.example.com/realms/myelin"]
    assert provider.require_mfa is True
    assert provider.client_id == "myelin-console"


def test_db_recovery_script_streamed_from_host_and_explicit():
    compose = yaml.safe_load((ROOT / "docker-compose.lite.yml").read_text(encoding="utf-8"))
    target = "/myelin-init/postgres-db-auth.sh"
    mounts = [v for v in compose["services"]["postgres"]["volumes"]
              if isinstance(v, dict) and v.get("target") == target]
    assert not mounts  # avoid stale Windows file handles after a Git checkout
    assert (ROOT / "deploy/compose/postgres-db-auth.sh").is_file()
    launcher = (ROOT / "scripts/windows/start-lite.ps1").read_text(encoding="utf-8")
    assert "[switch]$RepairDbAuth" in launcher
    assert "[IO.File]::ReadAllText($dbAuthPath)" in launcher
    assert '$dbAuthBody | & docker @Compose exec -T postgres' in launcher
    assert "sh -s -- check" in launcher
    assert "if (-not $RepairDbAuth)" in launcher
    assert "sh -s -- repair" in launcher


def test_lite_platform_image_is_overridable_and_consistent():
    compose = yaml.safe_load((ROOT / "docker-compose.lite.yml").read_text(encoding="utf-8"))
    image = compose["x-image"]
    assert image.startswith("${MYELIN_LITE_IMAGE:-ghcr.io/sudheerkumard/nerve-myelin:")
    assert not image.endswith(":1.10.0}")
    assert all(compose["services"][name]["image"] == image
               for name in ("migrate", "myelin-api", "myelin-worker"))
    launcher = (ROOT / "scripts/windows/start-lite.ps1").read_text(encoding="utf-8")
    assert "[string]$Image" in launcher
    assert "MYELIN_LITE_IMAGE" in launcher
    assert launcher.index("Checking local sign-in support") < launcher.index("Starting PostgreSQL")
    assert all(route in launcher for route in ("/local/config", "/local/login", "/local/register"))

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release channel contract: never silently keep stale platform images."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHANNEL = "stable-community"


def test_compose_platform_channel_and_pull_policy():
    for variant, override in (("lite", "MYELIN_LITE_IMAGE"), ("enterprise", "MYELIN_ENTERPRISE_IMAGE")):
        compose = yaml.safe_load((ROOT / f"docker-compose.{variant}.yml").read_text())
        expected = "${" + override + ":-ghcr.io/sudheerkumard/nerve-myelin:" + CHANNEL + "}"
        for service in ("myelin-api", "myelin-worker", "migrate"):
            assert compose["services"][service]["image"] == expected
            assert compose["services"][service]["pull_policy"] == "${MYELIN_PLATFORM_PULL_POLICY:-always}"


def test_release_channel_promoted_only_after_checked_image_and_helm():
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "needs: [test, security, lite-db-recovery, browser]" in ci
    assert "needs: [image, helm]" in ci
    assert "github.ref == 'refs/heads/main'" in ci
    assert "github.repository == 'sudheerkumard/nervve-devsecops'" in ci
    assert '"$IMAGE@$DIGEST"' in ci
    assert CHANNEL in ci
    assert "test-console-browser.py" in ci


def test_windows_startup_pulls_before_migrations_and_explicit_offline():
    helper = (ROOT / "scripts/windows/platform-image.ps1").read_text()
    assert "docker pull $Reference" in helper and "if ($pullStatus -ne 0)" in helper
    for name in ("start-lite", "start-enterprise"):
        script = (ROOT / f"scripts/windows/{name}.ps1").read_text()
        assert "[switch]$Offline" in script
        assert "Resolve-PlatformImage" in script
        assert 'MYELIN_PLATFORM_PULL_POLICY = "missing"' in script

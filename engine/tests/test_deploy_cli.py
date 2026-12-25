# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The deployer: `myelin apply` runs the declared deploy command and auto-rolls-back on failure; `myelin rollback`
runs the declared rollback command. These execute real (operator-provided) commands, so the actual deploy/rollback
action is no longer a placeholder."""
import os
import subprocess
import sys

from myelin_engine import release_cli as RC

ENV = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..")}
for k in ("MYELIN_SERVER", "GITHUB_SHA", "CI_COMMIT_SHA"):
    ENV.pop(k, None)


def _cfg(tmp_path, deploy, rollback="echo rolled {commit} {artifact} > " + "{marker}", health=None):
    marker = tmp_path / "out.txt"
    env = {"deploy": deploy.replace("{marker}", str(marker)), "rollback": rollback.replace("{marker}", str(marker))}
    if health:
        env["health"] = health
    import yaml
    p = tmp_path / "deploy.yaml"
    p.write_text(yaml.safe_dump({"environments": {"test": env}, "vars": {"rg": "myrg"}}))
    return str(p), marker


def _run(tmp_path, *args):
    return subprocess.run([sys.executable, "-m", "myelin_engine.cli", *args, "--config", str(tmp_path / "deploy.yaml")],
                          capture_output=True, text=True, env=ENV)


def test_subst_and_config_loader(tmp_path):
    assert RC._subst("deploy {artifact} to {environment}", {"artifact": "v2", "environment": "prod"}) == "deploy v2 to prod"
    path, _ = _cfg(tmp_path, "echo hi")
    cfg, used = RC._load_deploy_config(path)
    assert "test" in cfg["environments"] and used == path


def test_apply_runs_the_deploy_command(tmp_path):
    _cfg(tmp_path, "echo deployed {artifact} {rg} > {marker}")
    r = _run(tmp_path, "apply", "--repo", "shop", "--environment", "test", "--artifact", "v2")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "out.txt").read_text().strip() == "deployed v2 myrg"


def test_rollback_runs_the_rollback_command_with_last_good(tmp_path):
    _cfg(tmp_path, "false")   # deploy not used here
    r = _run(tmp_path, "rollback", "--repo", "shop", "--environment", "test", "--to", "abc1234", "--to-artifact", "v1")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "out.txt").read_text().strip() == "rolled abc1234 v1"


def test_apply_auto_rolls_back_when_the_deploy_fails(tmp_path):
    # deploy command fails; with --auto-rollback the rollback command runs and the overall result is the rollback's
    _cfg(tmp_path, "false", rollback="echo recovered {commit} > {marker}")
    r = _run(tmp_path, "apply", "--repo", "shop", "--environment", "test", "--auto-rollback", "--to", "deadbeef")
    assert r.returncode == 0, r.stderr
    assert "recovered" in (tmp_path / "out.txt").read_text()


def test_apply_without_auto_rollback_surfaces_the_failure(tmp_path):
    _cfg(tmp_path, "false")
    r = _run(tmp_path, "apply", "--repo", "shop", "--environment", "test")
    assert r.returncode != 0

# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Built-in git history secret scanner: finds a deleted credential, groups repeats, ignores placeholders."""
import subprocess

import pytest

from myelin_engine import normalize, secrets

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]


def _git(root, *args):
    subprocess.run([*GIT, "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    return tmp_path


def _commit(root, name, text, msg):
    (root / name).write_text(text)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", msg)


def _key():
    return "AK" + "IA" + "Q4XZ7N2PLM8RT5VB"        # built at run time: not a real credential


def test_deleted_secret_is_found_in_history(repo):
    _commit(repo, "cfg.py", f'AWS_KEY = "{_key()}"\n', "add config")
    _commit(repo, "cfg.py", "AWS_KEY = None\n", "remove key")
    res = secrets.scan_history(str(repo))
    assert len(res) == 1 and res[0]["File"] == "cfg.py" and res[0]["Commit"]
    f = normalize.gitleaks(res, "r")[0]
    assert f["source_tool"] == "myelin-history" and "git history" in f["title"]
    assert f["severity"] == "high" and f["secret_id"] and _key() not in str(f)


def test_secret_still_present_is_critical_and_grouped(repo):
    _commit(repo, "a.py", f'K = "{_key()}"\n', "one")
    _commit(repo, "b.py", f'K = "{_key()}"\n', "two")
    f = normalize.gitleaks(secrets.scan_history(str(repo)), "r")
    assert len(f) == 1 and f[0]["severity"] == "critical" and f[0]["occurrences"] == 2


def test_placeholder_public_example_and_binary_ignored(repo):
    _commit(repo, "a.py", 'K = "AKIAIOSFODNN7EXAMPLE"\nT = "changeme"\n', "docs")
    (repo / "x.png").write_bytes(b"\x89PNG" + _key().encode())
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "img")
    assert secrets.scan_history(str(repo)) == []


def test_not_a_git_repository_returns_nothing(tmp_path):
    assert secrets.scan_history(str(tmp_path)) == []


def test_history_scan_runs_in_a_full_scan(repo):
    from myelin_engine import orchestrator
    _commit(repo, "cfg.py", f'AWS_KEY = "{_key()}"\n', "add")
    _commit(repo, "cfg.py", "AWS_KEY = None\n", "remove")
    r = orchestrator.scan(str(repo), engines=["secrets"], use_external=True)
    hist = [f for f in r["findings"] if f.get("source_tool") == "myelin-history"]
    assert hist and r.get("inventory", {}).get("git_history", True)

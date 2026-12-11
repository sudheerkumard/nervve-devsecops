# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Build artifacts that are not container images (zip, NuGet, DACPAC): registered with their SHA-256 and signature status,
verified before deployment, and required by a stage."""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest  # noqa: E402

from app import releases as R  # noqa: E402
from tests.test_releases import Store, gate_ok  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "engine"))
from myelin_engine import release_cli as RC  # noqa: E402

SHA = "d" * 40
H1, H2 = "1" * 64, "2" * 64


def reg(s, name="Shop.1.2.0.nupkg", sha=H1, **kw):
    return R.record_artifact(s, {"repo": "shop", "commit": SHA, "name": name, "sha256": sha, **kw}, "ci")


def test_register_verify_and_replace():
    s = Store()
    a = reg(s, signature={"method": "nuget", "identity": "Acme Ltd", "verified": True}, version="1.2.0", size=1234)
    assert a["kind"] == "nuget" and a["signature"]["verified"] and R.artifact_kind("x.DACPAC") == "dacpac" and R.artifact_kind("x.tar.gz") == "tarball"
    assert R.verify_artifact(s, "shop", SHA, "Shop.1.2.0.nupkg", "sha256:" + H1)["ok"]
    bad = R.verify_artifact(s, "shop", SHA, "Shop.1.2.0.nupkg", H2)
    assert not bad["ok"] and "does not match" in bad["reason"]
    assert "never registered" in R.verify_artifact(s, "shop", SHA, "evil.zip", H1)["reason"]
    again = reg(s, sha=H2)                                                  # rebuilt: replaces, never duplicates
    assert again["id"] == a["id"] and len(R.artifacts(s, "shop", SHA)) == 1 and not again["signature"]["verified"]
    for body, msg in (({"name": "", "sha256": H1}, "name is required"), ({"name": "a.zip", "sha256": "xyz"}, "64-character"),
                      ({"name": "a.zip", "sha256": H1, "signature": {"method": "pgp?"}}, "signature.method")):
        with pytest.raises(R.ReleaseError, match=msg):
            R.record_artifact(s, {"repo": "shop", "commit": SHA, **body}, "ci")


def test_a_stage_can_require_registered_and_signed_artifacts():
    s = Store()
    st = R.validate_stages([{"name": "qa"}, {"name": "production", "after": ["qa"], "artifacts": {"required": True, "require_signature": True}}])
    prod = next(x for x in st if x["name"] == "production")
    assert st[0]["artifacts"] == {"required": False, "require_signature": False}

    def art(checks):
        return next(c for c in checks if c["id"] == "artifacts")
    ev = lambda: art(R.evaluate(s, "shop", SHA, prod, security_gate=gate_ok))      # noqa: E731
    assert ev()["status"] == "fail" and "myelin artifact register" in ev()["detail"]
    reg(s, "shop.zip")
    c = ev()
    assert c["status"] == "fail" and "not signed or not verified: shop.zip" in c["detail"]
    reg(s, "shop.zip", signature={"method": "cosign", "identity": "ci", "verified": True})
    assert ev()["status"] == "pass"
    assert all(c["id"] != "artifacts" for c in R.evaluate(s, "shop", SHA, st[0], security_gate=gate_ok))   # off by default


def parse(*argv):
    root = argparse.ArgumentParser(); sp = root.add_subparsers(dest="cmd"); RC.add_arguments(sp)
    return root.parse_args(list(argv))


def test_cli_registers_signs_and_blocks_a_swapped_file(tmp_path, monkeypatch, capsys):
    s = Store()
    f = tmp_path / "shop.zip"
    f.write_bytes(b"release build")
    sha = hashlib.sha256(b"release build").hexdigest()
    monkeypatch.setenv("MYELIN_SERVER", "https://x")

    def fake_api(server, method, path, body=None):
        if path.endswith("/verify"):
            return R.verify_artifact(s, body["repo"], body["commit"], body["name"], body["sha256"])
        return R.record_artifact(s, body, "ci")
    monkeypatch.setattr(RC, "_api", fake_api)
    ran = []
    monkeypatch.setattr(RC, "_run", lambda cmd, timeout=300: (ran.append(cmd), (0, "ok"))[1])
    monkeypatch.setattr(RC.shutil, "which", lambda t: "/usr/bin/" + t)
    a = parse("artifact", "register", "--repo", "shop", "--commit", SHA, "--file", str(f), "--sign", "cosign", "--identity", "github.com/acme/.*")
    assert RC.cmd_artifact(a) == 0 and [c[1] for c in ran] == ["sign-blob", "verify-blob"] and "signed (cosign)" in capsys.readouterr().out
    rec = R.artifacts(s, "shop", SHA)[0]
    assert rec["sha256"] == sha and rec["signature"]["verified"] and rec["size"] == 13
    v = parse("artifact", "verify", "--repo", "shop", "--commit", SHA, "--file", str(f), "--require-signed")
    assert RC.cmd_artifact(v) == 0
    f.write_bytes(b"tampered after the build")
    assert RC.cmd_artifact(v) == 1 and "does not match what the pipeline built" in capsys.readouterr().err
    # a tool that says no: the signature is recorded as unverified, or fails the job with --require-signed
    monkeypatch.setattr(RC, "_run", lambda cmd, timeout=300: (1, "no matching signatures"))
    n = parse("artifact", "register", "--repo", "shop", "--commit", SHA, "--file", str(f), "--verify-signature", "nuget")
    assert RC.cmd_artifact(n) == 0 and not R.artifacts(s, "shop", SHA)[0]["signature"]["verified"]
    n.require_signed = True
    with pytest.raises(SystemExit, match="failed nuget verification"):
        RC.cmd_artifact(n)

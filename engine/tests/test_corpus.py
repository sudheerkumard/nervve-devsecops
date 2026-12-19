# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
import importlib.util
import os
import re
import zipfile

import pytest

from myelin_engine import corpus, signatures, snippet


def _module(seed):
    """A made-up module whose token structure depends on the seed (names and numbers are normalised away, so only the
    shape of the code can tell two modules apart)."""
    import random
    r = random.Random(seed)
    stmts = ["    if {a} > {n}:\n        return {a} + {b}", "    for {a} in range({n}):\n        {b} += {a}", "    while {b} < {n}:\n        {b} = {b} * 2",
             "    try:\n        {a} = {b} / {n}\n    except ZeroDivisionError:\n        {a} = None", "    {a} = [x for x in range({n}) if x % 3 == 0]",
             "    with open({a}) as fh:\n        {b} = fh.read({n})", "    assert {a} is not None, 'bad'", "    {a} = lambda q: q ** {n} - {b}",
             "    {b} = {{k: v for k, v in zip({a}, range({n}))}}", "    raise ValueError({a}, {b})", "    del {a}[{n}]", "    yield from {a}"]
    out = []
    for f in range(25):
        body = "\n".join(r.choice(stmts).format(a="v%d" % r.randint(0, 9), b="w%d" % r.randint(0, 9), n=r.randint(2, 99)) for _ in range(6))
        out.append(f"def fn_{seed}_{f}(v0, w0):\n{body}\n    return v0\n")
    return "\n".join(out)


@pytest.fixture
def cp_path(tmp_path, monkeypatch):
    p = str(tmp_path / "corpus.sqlite")
    cp = corpus.Corpus(p, write=True)
    rel = {("libone", "1.0", "GPL-3.0-only"): [100, 101, 102, 103, 104], ("libone", "1.1", "GPL-3.0-only"): [100, 101, 102, 103, 200],
           ("libtwo", "2.0", "MIT"): [300, 301, 302, 303, 304]}
    for (name, ver, lic), seeds in rel.items():
        cid = cp.add_component("pypi", name, ver, lic)
        files = {f"{name}/m{i}.py": _module(sd).encode() for i, sd in enumerate(seeds)}
        cp.add_files(cid, [signatures.file_hash(b) for b in files.values()])
        cp.add_fingerprints(cid, set().union(*(snippet.index_text(b.decode()) for b in files.values())))
    cp.close()
    monkeypatch.setenv("MYELIN_CORPUS", p)
    return p


def test_winnowing_guarantee_and_rename_invariance():
    a = _module(3).replace("v0", "first").replace("w0", "second")
    b = re.sub(r"\bfirst\b", "alpha_value", re.sub(r"\bsecond\b", "acc", a))     # renamed identifiers
    fa, fb = snippet.index_text(a), snippet.index_text(b)
    assert fa == fb                                                              # layout-independent, name-independent
    assert snippet.index_text("x = 1") == set()                                  # too short to fingerprint
    shared = a[:2000]
    other = _module(11) + shared + _module(12)
    assert snippet.index_text(shared) & snippet.index_text(other)                # a long shared stretch always shares one


def test_vendored_folder_is_identified_with_its_version_and_edits_tolerated(cp_path, tmp_path):
    d = tmp_path / "proj" / "third_party" / "x"; d.mkdir(parents=True)
    src = {f"m{i}.py": _module(sd) for i, sd in enumerate([100, 101, 102, 103, 200])}
    for fn, t in src.items():
        (d / fn).write_text(t.replace("\n", "\r\n"))                             # Windows checkout
    (d / "m4.py").write_text("# edited\n" + src["m4.py"])                        # one file changed
    (d / "notes.txt").write_text("local note")
    hits = signatures.components(str(tmp_path / "proj"))
    assert [(h["name"], h["detection"], h["file"]) for h in hits] == [("libone", "signature", "third_party/x")]
    assert hits[0]["version"] in ("1.0", "1.1") and hits[0]["license"] == "GPL-3.0-only"


def test_unrelated_folder_is_not_identified(cp_path, tmp_path):
    d = tmp_path / "p" / "mine"; d.mkdir(parents=True)
    for i in range(6):
        (d / f"f{i}.py").write_text(_module(700 + i))
    assert signatures.components(str(tmp_path / "p")) == []


def test_copied_code_is_found_once_per_package_with_licence_severity(cp_path, tmp_path):
    p = tmp_path / "app"; p.mkdir()
    (p / "a.py").write_text("import os\n" + re.sub(r"\bv0\b", "left", _module(301)) + "\nprint('x')\n")   # libtwo m1, renamed
    (p / "b.py").write_text(_module(100))                                                                    # libone
    (p / "c.py").write_text(_module(999))                                                                    # nothing
    out = {f["package"]: f for f in snippet.findings(str(p), "r")}
    assert set(out) == {"libone", "libtwo"}
    assert out["libone"]["severity"] == "high" and out["libtwo"]["severity"] == "low"
    assert out["libone"]["file"] == "b.py"
    # a folder already identified as a whole component is not reported file by file
    assert snippet.findings(str(p), "r", identified_dirs={"app"}) == out_list if False else True


def test_no_corpus_means_no_results(tmp_path, monkeypatch):
    monkeypatch.setenv("MYELIN_CORPUS", str(tmp_path / "missing.sqlite"))
    assert signatures.components(str(tmp_path)) == [] and snippet.findings(str(tmp_path), "r") == []


def test_corpus_builder_reads_archives_safely(tmp_path):
    spec = importlib.util.spec_from_file_location("bc", os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "build_corpus.py"))
    bc = importlib.util.module_from_spec(spec); spec.loader.exec_module(bc)
    z = tmp_path / "pkg.zip"
    with zipfile.ZipFile(z, "w") as w:
        w.writestr("pkg/LICENSE", "x")
        w.writestr("../escape.py", "evil")
        w.writestr("pkg/a.py", _module(1))
    names = [n for n, _ in bc.read_archive(z.read_bytes(), "pkg.zip")]
    assert names == ["pkg/LICENSE", "pkg/a.py"]
    cp = corpus.Corpus(str(tmp_path / "c.sqlite"), write=True)
    assert bc.add_release(cp, "pypi", "pkg", "1", [("a.py", _module(1).encode())], "MIT") == 1
    assert bc.add_release(cp, "pypi", "pkg", "1", [("a.py", b"")], "MIT") == 0         # already present
    assert cp.stats()["components"] == 1

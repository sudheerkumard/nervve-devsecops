# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Built-in pattern rules for request-data weaknesses: each rule has code it must flag and code it must leave alone."""
import pytest

from myelin_engine import builtin_rules

# (file name, source line, rule that must fire, or None when the line is safe and nothing may fire for that weakness)
CASES = [
    ("a.py", 'cur.execute("SELECT * FROM u WHERE n=\'%s\'" % name)', "NM-SAST-056"),
    ("a.py", 'cur.execute(f"SELECT * FROM u WHERE n=\'{name}\'")', "NM-SAST-056"),
    ("a.py", 'cur.execute("SELECT * FROM u WHERE n=\'" + name + "\'")', "NM-SAST-056"),
    ("a.py", 'cur.execute("SELECT * FROM u WHERE n=\'{}\'".format(name))', "NM-SAST-056"),
    ("a.py", 'cur.execute("SELECT * FROM u WHERE n=%s", (name,))', None),
    ("a.py", 'cur.execute("SELECT count(*) FROM u")', None),
    ("b.js", "cp.exec('ls ' + req.query.d);", "NM-SAST-018"),
    ("b.js", "childProcess.execSync(`ls ${dir}`);", "NM-SAST-018"),
    ("b.js", "cp.exec('ls -l');", None),
    ("b.js", "const m = re.exec('a' + b);", None),
    ("b.js", 'db.query("select * from t where id=" + req.query.id);', "NM-SAST-057"),
    ("b.js", "db.query(`select * from t where id=${id}`);", "NM-SAST-057"),
    ("b.js", 'db.query("select * from t where id=?", [id]);', None),
    ("b.js", "res.send(fs.readFileSync(req.query.p));", "NM-SAST-058"),
    ("b.js", "fs.readFile(path.join(base, req.params.name), cb);", "NM-SAST-058"),
    ("b.js", "fs.readFileSync('/etc/app/config.json');", None),
    ("b.js", "res.redirect(req.query.next);", "NM-SAST-060"),
    ("b.js", "res.redirect(302, req.body.url);", "NM-SAST-060"),
    ("b.js", "res.redirect('/home');", None),
    ("c.py", 'data = open(request.args["p"]).read()', "NM-SAST-059"),
    ("c.py", "return send_file(request.args.get('f'))", "NM-SAST-059"),
    ("c.py", 'data = open("fixed.txt").read()', None),
    ("c.py", 'return redirect(request.args["next"])', "NM-SAST-061"),
    ("c.py", 'return redirect(url_for("home"))', None),
    ("c.py", "return eval(x)", "NM-SAST-062"),
    ("c.py", "exec(code, ns)", "NM-SAST-062"),
    ("c.py", "value = ast.literal_eval(x)", None),
    ("c.py", "model.eval()", None),
    ("c.py", 'total = eval("1 + 1")', None),
    ("D.java", "new java.io.ObjectInputStream(in).readObject();", "NM-SAST-023"),
    ("D.java", "new ObjectInputStream(in).readObject();", "NM-SAST-023"),
]
NEW = {"NM-SAST-018", "NM-SAST-023", "NM-SAST-056", "NM-SAST-057", "NM-SAST-058", "NM-SAST-059", "NM-SAST-060", "NM-SAST-061", "NM-SAST-062"}


@pytest.mark.parametrize("name,line,rule", CASES)
def test_rule_fires_on_unsafe_code_and_stays_quiet_on_safe_code(tmp_path, name, line, rule):
    (tmp_path / name).write_text(line + "\n")
    fired = {f["rule_id"] for f in builtin_rules.scan_path(str(tmp_path))} & NEW
    if rule:
        assert rule in fired, f"{rule} should flag: {line}"
    else:
        assert not fired, f"{sorted(fired)} flagged safe code: {line}"


def test_one_finding_per_weakness_per_line(tmp_path):
    """The older SQL rule and the new one both match this line; the report must show it once."""
    (tmp_path / "a.py").write_text('db.execute(f"SELECT * FROM orders WHERE id = {oid}")\n')
    found = [f for f in builtin_rules.scan_path(str(tmp_path)) if f["cwe"] == "CWE-89"]
    assert len(found) == 1


def test_workflow_that_is_not_valid_yaml_still_reports_the_pipeline_takeover_pattern(tmp_path):
    """An unquoted expression inside a flow mapping is not valid YAML; the file must not slip through unchecked."""
    from myelin_engine import cicd_posture
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                               "      - uses: actions/checkout@v4\n        with: {ref: ${{ github.event.pull_request.head.sha }}}\n"
                               "      - run: echo '${{ toJSON(secrets) }}'\n")
    rules = {f["rule_id"] for f in cicd_posture.scan_path(str(tmp_path))}
    assert {"NM-CICD-002", "NM-CICD-013"} <= rules


def test_trusted_workflow_that_is_not_valid_yaml_is_not_flagged_for_takeover(tmp_path):
    from myelin_engine import cicd_posture
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("on: push\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with: {ref: ${{ github.event.pull_request.head.sha }}}\n")
    assert "NM-CICD-002" not in {f["rule_id"] for f in cicd_posture.scan_path(str(tmp_path))}


def test_dependency_scan_without_osv_data_is_reported_as_partial(tmp_path, monkeypatch):
    """A dependency scan that used only the small bundled advisory set must say so instead of reporting full coverage."""
    from myelin_engine import orchestrator
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    monkeypatch.delenv("MYELIN_OSV_EXPORT_DIR", raising=False)
    monkeypatch.setenv("MYELIN_ADVISORY_PACK", str(tmp_path / "none"))
    (tmp_path / "requirements.txt").write_text("flask==0.12\n")
    res = orchestrator.scan(str(tmp_path), repo="t", builtin_only=True) if "builtin_only" in orchestrator.scan.__code__.co_varnames \
        else orchestrator.scan(str(tmp_path), repo="t")
    sca = res["coverage"]["sca"]
    assert sca["status"] == "partial" and "advisory" in " ".join(sca["limitations"]).lower()

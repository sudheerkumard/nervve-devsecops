# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""SBOM projects, repository export and purge, remediation plan, licence reasons, inline advisory jobs."""
import base64
import io
import json
import os
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402

c = TestClient(main.app)
H = {"X-API-Key": "nm_demo_9f2c41e7b8"}

CDX = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
    {"type": "library", "bom-ref": "a", "name": "lodash", "version": "4.17.11", "purl": "pkg:npm/lodash@4.17.11",
     "licenses": [{"license": {"id": "MIT"}}]},
    {"type": "library", "bom-ref": "b", "name": "gplthing", "version": "1.0", "purl": "pkg:npm/gplthing@1.0",
     "licenses": [{"license": {"id": "GPL-3.0-only"}}]},
    {"type": "library", "bom-ref": "c", "name": "mystery", "version": "2.0", "purl": "pkg:npm/mystery@2.0"}]}
SPDX = {"spdxVersion": "SPDX-2.3", "packages": [
    {"SPDXID": "SPDXRef-1", "name": "lodash", "versionInfo": "4.17.11", "licenseConcluded": "NOASSERTION",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.11"}]},
    {"SPDXID": "SPDXRef-2", "name": "requests", "versionInfo": "2.31.0", "licenseConcluded": "Apache-2.0",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.31.0"}]}]}


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("web/bom.json", json.dumps(CDX))
        z.writestr("api/sbom.spdx.json", json.dumps(SPDX))
        z.writestr("notes.txt", "ignored")
    return base64.b64encode(buf.getvalue()).decode()


def test_sbom_zip_becomes_one_project_without_touching_findings():
    before = c.get("/api/findings", params={"limit": 1}).json()["total"]
    r = c.post("/api/v1/sbom-projects", headers=H, json={"name": "Checkout suite", "files": [
        {"filename": "suite.zip", "content_b64": _zip()}]})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["components"] == 4 and len(d["files"]) == 2 and all("error" not in f for f in d["files"])
    lic = {x["package"]: x for x in d["licences"]}
    assert lic["lodash"]["decision"] == "allow" and set(lic["lodash"]["sources"]) == {"suite.zip/web/bom.json", "suite.zip/api/sbom.spdx.json"}
    assert lic["gplthing"]["decision"] == "review" and "strong copyleft" in lic["gplthing"]["reason"]
    assert "declares no licence" in lic["mystery"]["reason"] and lic["mystery"]["action"]
    assert len({x["reason"] for x in d["licences"]}) == len(d["licences"])          # every reason is specific
    assert c.get("/api/findings", params={"limit": 1}).json()["total"] == before     # the dashboard is not affected
    assert "Checkout suite" in [p["name"] for p in c.get("/api/v1/sbom-projects", headers=H).json()["items"]]
    html = c.get("/api/v1/sbom-projects/Checkout suite/report", headers=H)
    assert html.status_code == 200 and "Document control" in html.text and "gplthing" in html.text
    csv = c.get("/api/v1/sbom-projects/Checkout suite/report", params={"format": "csv"}, headers=H).text
    assert csv.splitlines()[0].startswith("type,package") and "gplthing" in csv
    cdx = c.get("/api/v1/sbom-projects/Checkout suite/report", params={"format": "cyclonedx"}, headers=H).json()
    assert cdx["bomFormat"] == "CycloneDX" and len(cdx["components"]) == 4
    rep = c.get("/api/v1/licenses/report", params={"repo": "SBOM: Checkout suite"}, headers=H).json()
    assert rep["components_evaluated"] == 4 and "SBOM: Checkout suite" in rep["all_repositories"]
    assert c.delete("/api/v1/sbom-projects/Checkout suite", headers=H).status_code == 204
    assert c.get("/api/v1/sbom-projects/Checkout suite", headers=H).status_code == 404


def test_sbom_upload_rejects_non_sbom_files():
    bad = base64.b64encode(b'{"hello": "world"}').decode()
    r = c.post("/api/v1/sbom-projects", headers=H, json={"name": "Bad", "files": [{"filename": "x.json", "content_b64": bad}]})
    assert r.status_code == 422
    doc = base64.b64encode(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><bom>&e;</bom>').decode()
    r = c.post("/api/v1/sbom-projects", headers=H, json={"name": "Xxe", "files": [{"filename": "b.xml", "content_b64": doc}]})
    assert r.status_code == 422


def test_remediation_plan_groups_findings_with_steps():
    r = c.get("/api/v1/findings/remediation-plan", headers=H)
    assert r.status_code == 200 and "Remediation plan" in r.text and "<ol>" in r.text and "Verify:" in r.text


def test_repository_export_and_purge():
    r = c.get("/api/v1/repos/sources/export", headers=H)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert "repositories.csv" in z.namelist() and z.read("repositories.csv").decode().startswith("repository,url")
    # purge removes the repository's findings and SBOM
    store = main.DEMO
    store.db.setdefault("findings", []).append({"id": "f-purge-1", "fingerprint": "fp-purge-1", "repo": "purge-me",
                                                 "engine": "sast", "status": "open", "priority": "P2", "mrs": 10,
                                                 "severity": "low", "title": "x"})
    store.db.setdefault("sboms", {})["purge-me"] = {"components": []}
    assert store.purge_repo("purge-me")["findings"] == 1
    assert not any(f.get("repo") == "purge-me" for f in store.db["findings"]) and "purge-me" not in store.db["sboms"]


def test_advisory_jobs_drain_inline(monkeypatch):
    ran = []
    monkeypatch.setattr(main, "_run_advisory_feed_sync", lambda jid, source, tenant, purls, cves, actor, scope=None: ran.append(source))

    class S:
        jobs = [{"id": "j1", "kind": "advisory_sync", "source": "EPSS", "counters": {"targets": ["CVE-2021-44228"]}},
                {"id": "j2", "kind": "other", "source": "EPSS"}]
        failed = []

        def claim_import_job(self, *a):
            return self.jobs.pop(0) if self.jobs else None

        def update_import_job(self, jid, status, **kw):
            self.failed.append((jid, status))
    s = S()
    assert main.drain_advisory_jobs(s, None, "w1") == 1 and ran == ["EPSS"] and s.failed == [("j2", "failed")]


def test_combined_report_for_several_sbom_projects():
    one = base64.b64encode(json.dumps(CDX).encode()).decode()
    two = base64.b64encode(json.dumps(SPDX).encode()).decode()
    for name, b in (("Combo A", one), ("Combo B", two)):
        assert c.post("/api/v1/sbom-projects", headers=H, json={"name": name, "replace": True, "files": [
            {"filename": f"{name}.json", "content_b64": b}]}).status_code == 201
    q = [("projects", "Combo A"), ("projects", "Combo B")]
    html = c.get("/api/v1/sbom-report", headers=H, params=q)
    assert html.status_code == 200 and "Projects in this report" in html.text
    assert "Combo A, Combo B" in html.text               # lodash is in both projects and listed once
    csv = c.get("/api/v1/sbom-report", headers=H, params=q + [("format", "csv")])
    lines = [x for x in csv.text.splitlines() if x.startswith('"licence","lodash"')]
    assert len(lines) == 1 and "Combo A; Combo B" in lines[0]
    cdx = c.get("/api/v1/sbom-report", headers=H, params=q + [("format", "cyclonedx")]).json()
    assert {x.get("name") for x in cdx["components"]} >= {"lodash", "gplthing", "requests"}
    assert c.get("/api/v1/sbom-report", headers=H, params=[("projects", "nope")]).status_code == 404
    for name in ("Combo A", "Combo B"):
        assert c.delete(f"/api/v1/sbom-projects/{name}", headers=H).status_code == 204


def test_bulk_delete_repositories(monkeypatch):
    class Sources:
        rows = {"r1": {"id": "r1", "name": "bulk-one", "status": "done"},
                "r2": {"id": "r2", "name": "bulk-two", "status": "done"},
                "r3": {"id": "r3", "name": "bulk-busy", "status": "running", "updated_at": "2999-01-01T00:00:00+00:00"}}

        def get(self, tenant, sid):
            return self.rows.get(sid)

        def delete(self, tenant, sid):
            self.rows.pop(sid)
    fake = Sources()
    monkeypatch.setattr(main, "SOURCES", fake)
    monkeypatch.setattr(main.RS, "is_stale", lambda src: False)
    store = main.DEMO
    store.db.setdefault("findings", []).append({"id": "f-bulk-1", "fingerprint": "fp-bulk-1", "repo": "bulk-two",
                                                 "engine": "sast", "status": "open", "priority": "P2", "mrs": 10,
                                                 "severity": "low", "title": "x"})
    r = c.post("/api/v1/repos/sources/bulk-delete", headers=H, json={"ids": ["r1", "r2", "r3", "nope"], "purge": True})
    assert r.status_code == 200, r.text
    d = r.json()
    assert {x["name"] for x in d["deleted"]} == {"bulk-one", "bulk-two"}
    assert {x["reason"] for x in d["skipped"]} == {"a scan is in progress", "not found"}
    assert set(fake.rows) == {"r3"} and not any(f.get("repo") == "bulk-two" for f in store.db["findings"])
    assert c.post("/api/v1/repos/sources/bulk-delete", headers=H, json={"ids": []}).status_code == 422


def test_purge_repositories_without_a_source(monkeypatch):
    class Sources:
        rows = [{"id": "s1", "name": "has-source", "status": "done"}, {"id": "s2", "name": "busy", "status": "running"}]

        def list(self, tenant):
            return list(self.rows)

        def delete(self, tenant, sid):
            self.rows = [r for r in self.rows if r["id"] != sid]
    fake = Sources()
    monkeypatch.setattr(main, "SOURCES", fake)
    monkeypatch.setattr(main.RS, "is_stale", lambda src: False)
    store = main.DEMO
    for repo in ("orphan-history", "has-source", "busy"):
        store.db.setdefault("repos", []).append({"name": repo})
        store.db.setdefault("findings", []).append({"id": f"f-{repo}", "fingerprint": f"fp-{repo}", "repo": repo, "engine": "sast",
                                                     "status": "open", "priority": "P2", "mrs": 10, "severity": "low", "title": "x"})
    r = c.post("/api/v1/repos/purge", headers=H, json={"names": ["orphan-history", "has-source", "busy"]})
    assert r.status_code == 200, r.text
    d = r.json()
    assert {x["name"] for x in d["deleted"]} == {"orphan-history", "has-source"} and d["skipped"][0]["name"] == "busy"
    names = {x["name"] for x in store.db["repos"]}
    assert "orphan-history" not in names and "has-source" not in names and "busy" in names
    assert not any(f["repo"] in ("orphan-history", "has-source") for f in store.db["findings"])
    assert [x["name"] for x in fake.rows] == ["busy"]
    assert c.post("/api/v1/repos/purge", headers=H, json={"names": []}).status_code == 422


def test_sbom_and_findings_excel_downloads():
    openpyxl = __import__("pytest").importorskip("openpyxl")
    one = base64.b64encode(json.dumps(CDX).encode()).decode()
    assert c.post("/api/v1/sbom-projects", headers=H, json={"name": "Xl A", "replace": True, "files": [
        {"filename": "xl.json", "content_b64": one}]}).status_code == 201
    r = c.get("/api/v1/sbom-projects/Xl A/report", headers=H, params={"format": "xlsx"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/vnd.openxmlformats")
    assert ".xlsx" in r.headers["content-disposition"]
    wb = openpyxl.load_workbook(io.BytesIO(r.content))
    assert "Executive Dashboard" in wb.sheetnames and "All Original Component Records" in wb.sheetnames
    r = c.get("/api/v1/sbom-report", headers=H, params=[("projects", "Xl A"), ("format", "xlsx")])
    assert r.status_code == 200 and openpyxl.load_workbook(io.BytesIO(r.content)).sheetnames[0] == "Executive Dashboard"
    r = c.get("/api/v1/findings/export", headers=H, params={"status": "all", "format": "xlsx"})
    assert r.status_code == 200 and "Findings" in openpyxl.load_workbook(io.BytesIO(r.content)).sheetnames
    assert c.get("/api/v1/findings/export", headers=H, params={"format": "pdf"}).status_code == 422
    assert c.delete("/api/v1/sbom-projects/Xl A", headers=H).status_code == 204

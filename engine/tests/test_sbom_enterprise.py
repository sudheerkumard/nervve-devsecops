# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""SBOM coverage inventory, learned identities, Excel workbooks, CSV safety and opt-in usage statistics."""
import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from myelin_engine import learned, sbom, sbom_analysis, sbom_coverage, sbom_workbook, telemetry  # noqa: E402

openpyxl = pytest.importorskip("openpyxl")

DOC = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
    {"type": "library", "name": "requests", "version": "2.19.0", "purl": "pkg:pypi/requests@2.19.0"},
    {"type": "container", "name": "rabbitmq", "version": "3.8.0", "purl": "pkg:docker/rabbitmq@3.8.0"},
    {"type": "container", "name": "haproxy", "version": "1.8"},
    {"type": "application", "name": "Identity service", "version": "1.0"},
    {"type": "library", "name": "Project 01"},
    {"type": "library", "name": "paho-mqtt", "version": "1.6.1"},
    {"type": "library", "name": "=cmd|calc", "version": "1"},
    {"type": "library", "name": "fonts-dejavu-core", "version": "2.37-2", "purl": "pkg:deb/debian/fonts-dejavu-core@2.37-2?distro=debian-12"}]}


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    monkeypatch.setenv("MYELIN_LEARNED_FILE", str(tmp_path / "learned.json"))
    monkeypatch.setenv("MYELIN_TELEMETRY_FILE", str(tmp_path / "telemetry.json"))
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.delenv("MYELIN_TELEMETRY", raising=False)
    monkeypatch.setattr(telemetry, "DEFAULT_URL", "")       # tests must never send anything to the real receiver


def _analyse(name="proj", doc=DOC):
    return sbom_analysis.analyse(name, [(f"{name}.cdx.json", json.dumps(doc).encode())])


def test_every_component_gets_a_status_and_none_is_dropped():
    rec = _analyse()
    inv = {r["name"]: r for r in rec["inventory"]}
    assert len(rec["inventory"]) == len(DOC["components"])
    assert inv["rabbitmq"]["status"] == "container" and inv["haproxy"]["status"] == "container"
    assert inv["Identity service"]["status"] == "first-party" and inv["Project 01"]["status"] == "first-party"
    assert inv["paho-mqtt"]["status"] == "unidentified" and "myelin sbom map" in inv["paho-mqtt"]["next_step"]
    assert inv["requests"]["status"] == "scanned" and inv["fonts-dejavu-core"]["status"] == "scanned"
    assert rec["coverage"]["total"] == 8 and rec["coverage"]["by_status"]["container"] == 2
    assert "listed in the coverage inventory" in rec["files"][0]["format"]
    assert rec["files"][0]["listed"] == 8


def test_container_tag_end_of_life_is_reported():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "container", "name": "rabbitmq", "version": "3.8", "purl": "pkg:docker/rabbitmq@3.8"}]}
    rec = _analyse("img", doc)
    assert any("RabbitMQ" in e["title"] for e in rec["end_of_life"])


def test_learning_identifies_a_name_after_two_sightings_and_never_when_ambiguous():
    assert learned.identify("paho-mqtt") is None
    comp = {"ecosystem": "pypi", "name": "paho-mqtt"}
    learned.learn([comp])
    assert learned.identify("paho-mqtt") is None                    # one sighting is not enough
    learned.learn([comp])
    assert learned.identify("PAHO-MQTT")[0] == "pypi"
    learned.learn([{"ecosystem": "npm", "name": "paho-mqtt"}])
    assert learned.identify("paho-mqtt") is None                    # seen in two ecosystems: never guess
    learned.map_name("paho-mqtt", "pypi")
    assert learned.identify("paho-mqtt")[0] == "pypi" and "by a person" in learned.identify("paho-mqtt")[1]


def test_learned_name_is_scanned_and_marked_in_the_next_sbom():
    for _ in range(2):
        learned.learn([{"ecosystem": "pypi", "name": "paho-mqtt"}])
    rec = _analyse()
    row = next(r for r in rec["inventory"] if r["name"] == "paho-mqtt")
    assert row["status"] == "learned" and "seen 2 times as pypi" in row["identified_by"]
    assert any(c["name"] == "paho-mqtt" for c in rec["sbom"]["components"])


def test_learning_can_be_switched_off(monkeypatch):
    monkeypatch.setenv("MYELIN_LEARNING", "0")
    learned.learn([{"ecosystem": "pypi", "name": "x"}] * 3)
    assert learned.stats()["names_learned"] == 0 and learned.identify("x") is None


def test_repo_declares_images_os_packages_and_project_references(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.11-slim AS base\nFROM base\nRUN apt-get update && apt-get install -y --no-install-recommends "
                                         "libgl1 curl=7.88.1-10 && pip install flask-sock pillow==9.0.0\nCOPY --from=bluenviron/mediamtx:1.0 /a /a\n")
    (tmp_path / "docker-compose.yml").write_text("services:\n  a:\n    image: rabbitmq:3.12\n  b:\n    image: ${REGISTRY}/x:1\n")
    (tmp_path / "App.csproj").write_text('<Project><ItemGroup><ProjectReference Include="..\\Core\\Core.csproj"/><PackageReference Include="Serilog"/>'
                                         '<Reference Include="HVS.Protocol"/></ItemGroup></Project>')
    ex = {(e["kind"], e["name"]): e for e in sbom_coverage.declared_extras(str(tmp_path), [])}
    assert ex[("container-image", "python")]["version"] == "3.11-slim"
    assert ("container-image", "base") not in ex                      # an earlier build stage, not an image
    assert ("container-image", "mediamtx") not in ex and ("container-image", "bluenviron/mediamtx") in ex
    assert ex[("os-package", "libgl1")]["status"] == "unversioned" and ex[("os-package", "curl")]["version"] == "7.88.1-10"
    assert ex[("pip-install", "pillow")]["status"] == "scanned" and ex[("pip-install", "flask-sock")]["status"] == "unversioned"
    assert ex[("project-reference", "Core")]["status"] == "first-party"
    assert ex[("unversioned-package", "Serilog")]["status"] == "unversioned"
    assert ex[("assembly-reference", "HVS.Protocol")]["status"] == "unidentified"
    assert not any("$" in e["name"] for e in ex.values())
    pinned = sbom_coverage.pinned_components(list(ex.values()))
    assert [(c["name"], c["version"]) for c in pinned] == [("pillow", "9.0.0")]


def _book(rec, **kw):
    return openpyxl.load_workbook(io.BytesIO(sbom_workbook.build(rec, "Acme", **kw)))


def test_workbook_has_every_enterprise_tab_and_keeps_all_original_records():
    a, b = _analyse("repo-a"), _analyse("repo-b")
    wb = _book(sbom_analysis.combine([a, b]))
    assert wb.sheetnames[:8] == ["Executive Dashboard", "Assessment", "Repos Summary", "All Original Component Records",
                                 "Unique Component Versions", "Repository-Component Mapping", "Component-Vuln Correlation", "Input Inventory"]
    originals = wb["All Original Component Records"]
    assert originals.max_row - 4 == 16                                # 8 components x 2 repositories, duplicates kept
    uniq = wb["Unique Component Versions"]
    assert uniq.max_row - 4 == 8 and any(uniq.cell(row=r, column=5).value == 2 for r in range(5, uniq.max_row + 1))
    repos = wb["Repos Summary"]
    assert {repos.cell(row=r, column=1).value for r in (5, 6)} == {"repo-a", "repo-b"}
    assert wb["Input Inventory"].max_row >= 6
    assert len(wb["Executive Dashboard"]._charts) >= 3


def test_workbook_text_starting_with_equals_stays_text():
    wb = _book(_analyse())
    values = [(c.value, c.data_type) for row in wb["All Original Component Records"].iter_rows(min_row=5) for c in row if c.value == "=cmd|calc"]
    assert values and all(t == "s" for _, t in values)


def test_correlation_matrix_marks_repositories_affected_by_a_vulnerability():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15"}]}
    wb = _book(sbom_analysis.combine([_analyse("one", doc), _analyse("two", doc)]))
    ws = wb["Component-Vuln Correlation"]
    assert ws.cell(row=4, column=11).value == "one" and ws.cell(row=4, column=12).value == "two"
    assert ws.cell(row=5, column=1).value == "lodash" and ws.cell(row=5, column=11).value == "●" and ws.cell(row=5, column=12).value == "●"
    assert ws.cell(row=5, column=10).value == 2


def test_workbook_for_a_project_stored_before_the_inventory_existed():
    rec = _analyse()
    rec.pop("inventory")
    wb = _book(rec)
    assert wb["All Original Component Records"].max_row > 4


def test_findings_workbook_adds_findings_tabs():
    fs = [{"repo": "svc", "engine": "sca", "severity": "high", "package": "lodash", "version": "4.17.15", "ecosystem": "npm", "rule_id": "CVE-2021-23337",
           "title": "x", "mrs": 70, "status": "open", "fixed_version": "4.17.21"},
          {"repo": "svc", "engine": "sast", "severity": "medium", "rule_id": "NM-SAST-001", "title": "y", "file": "a.py", "line": 3, "mrs": 40, "status": "open"}]
    wb = _book(sbom_workbook.from_findings(fs), findings=fs, title="Vulnerability Scan Assessment")
    assert "Findings" in wb.sheetnames and "Findings by Rule" in wb.sheetnames
    assert wb["Findings"].max_row - 4 == 2 and wb["Vulnerabilities"].max_row - 4 == 1


def test_csv_report_does_not_run_a_component_name_as_a_formula():
    csv_text = sbom_analysis.to_csv({"licences": [{"package": "=cmd|calc", "version": "1"}],
                                     "inventory": [{"name": "+evil", "version": "", "status": "unidentified", "reason": "r", "next_step": "n",
                                                    "ecosystem": "unknown", "sbom_file": "a.json", "project": "p"}]})
    assert '"\'=cmd|calc"' in csv_text and '"=cmd|calc"' not in csv_text
    assert '"coverage-gap","\'+evil"' in csv_text


def test_os_advisory_lookup_failure_does_not_stop_the_analysis(monkeypatch):
    monkeypatch.delenv("MYELIN_OFFLINE")
    from myelin_engine import vulndb

    def boom(*a, **k):
        raise OSError("blocked")
    monkeypatch.setattr(vulndb, "_http_json", boom)
    vulndb._FAILS.clear()
    rec = _analyse()                                                    # used to raise OSError from the OSV batch call
    assert rec["components"] >= 2


def test_telemetry_is_off_until_a_person_turns_it_on_and_shows_what_it_sends(monkeypatch):
    monkeypatch.delenv("MYELIN_OFFLINE")
    assert telemetry.enabled() is False
    telemetry.record_scan({"findings": [], "engines": ["sast"]})
    assert not os.path.exists(telemetry._outbox_path())
    telemetry.enable()
    assert telemetry.enabled() is True
    telemetry.record_scan({"findings": [{"severity": "high", "title": "SECRET", "file": "/home/x/y.py"}] * 17, "engines": ["sast", "sca"],
                           "components": 214, "duration_s": 9, "repo": "my-private-repo", "path": "/home/x"})
    sent = json.loads(open(telemetry._outbox_path()).read().splitlines()[0])
    assert set(sent) == {"schema", "event", "install_id", "version", "edition", "os", "python", "engines", "duration_s", "components", "findings", "day"}
    assert sent["components"] == 200 and sent["findings"] == {"high": 20}      # rounded
    assert "SECRET" not in json.dumps(sent) and "my-private-repo" not in json.dumps(sent) and "/home/x" not in json.dumps(sent)


def test_telemetry_respects_offline_do_not_track_and_disable(monkeypatch):
    monkeypatch.delenv("MYELIN_OFFLINE")
    telemetry.enable()
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    assert telemetry.enabled() is False
    monkeypatch.delenv("DO_NOT_TRACK")
    monkeypatch.setenv("MYELIN_OFFLINE", "1")
    assert telemetry.enabled() is False
    monkeypatch.delenv("MYELIN_OFFLINE")
    telemetry.disable()
    assert telemetry.enabled() is False and not os.path.exists(telemetry._consent_path())


def test_telemetry_never_sends_over_plain_http(monkeypatch):
    monkeypatch.delenv("MYELIN_OFFLINE")
    telemetry.enable()
    monkeypatch.setenv("MYELIN_TELEMETRY_URL", "http://example.invalid/collect")
    called = []
    monkeypatch.setattr(telemetry.urllib.request, "urlopen", lambda *a, **k: called.append(1))
    telemetry._append(telemetry.payload({"findings": [], "engines": []}))
    telemetry._flush()
    assert called == [] and os.path.exists(telemetry._outbox_path())

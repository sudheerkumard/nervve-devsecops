# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Database migration checks: Flyway, Liquibase, SQL Server database projects and DACPAC scripts."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from myelin_engine import db_migrations as D  # noqa: E402


def tree(tmp_path, files):
    for p, text in files.items():
        f = tmp_path / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return D.scan_path(str(tmp_path), "shop")


def ids(found, file=None):
    return sorted(f["rule_id"] for f in found if file is None or f["file"] == file)


def test_destructive_privileged_and_credential_changes_are_found(tmp_path):
    found = tree(tmp_path, {"db/migration/V3__cleanup.sql": (
        "-- DROP TABLE commented_out;\nALTER TABLE users DROP COLUMN ssn;\nDELETE FROM audit_log;\n"
        "UPDATE users SET active = 0 WHERE id = 7;\nGRANT ALL PRIVILEGES ON DATABASE shop TO PUBLIC;\n"
        "CREATE LOGIN svc WITH PASSWORD = 'Winter2026!';\nEXEC sp_configure 'xp_cmdshell', 1;\nALTER DATABASE shop SET TRUSTWORTHY ON;\n"
        "CREATE INDEX ix_users_email ON users(email);\n")})
    assert ids(found) == ["NM-DB-001", "NM-DB-002", "NM-DB-003", "NM-DB-004", "NM-DB-005", "NM-DB-006", "NM-DB-007"]
    one = {f["rule_id"]: f for f in found}
    assert one["NM-DB-001"]["line"] == 2 and one["NM-DB-004"]["severity"] == "critical" and one["NM-DB-002"]["line"] == 3
    assert all(f["engine"] == "iac" and f["file"] == "db/migration/V3__cleanup.sql" for f in found)


def test_safe_migrations_and_other_sql_are_quiet(tmp_path):
    found = tree(tmp_path, {
        "db/migration/V4__safe.sql": "UPDATE a SET b = 1 WHERE c = 2;\nCREATE INDEX CONCURRENTLY ix ON a(b);\nALTER TABLE a ADD COLUMN n int NULL;\n"
                                     "CREATE LOGIN svc WITH PASSWORD = '$(SVC_PASSWORD)';\n",
        "src/report.sql": "DROP TABLE tmp_report;",                       # not a migration folder: out of scope
        "flyway.conf": "flyway.password=${env.DB_PASSWORD}\nflyway.cleanDisabled=true\n"})
    assert found == []


def test_flyway_and_liquibase_hygiene(tmp_path):
    found = tree(tmp_path, {
        "flyway.conf": "flyway.url=jdbc:sqlserver://x\nflyway.password=hunter2\nflyway.cleanDisabled=false\n",
        "db/migration/V1__a.sql": "select 1;", "db/migration/V1__b.sql": "select 2;", "db/migration/V1_1__c.sql": "select 3;",
        "db/changelog/changelog.xml": '<databaseChangeLog><changeSet id="1" author="a"><dropTable tableName="x"/></changeSet>'
                                      '<changeSet id="2" author="a"><createTable tableName="y"/><rollback><dropTable tableName="y"/></rollback></changeSet>'
                                      '</databaseChangeLog>',
        "db/lb.sql": "--liquibase formatted sql\n--changeset a:1\nCREATE TABLE z(i int);\n--rollback DROP TABLE z;\n--changeset a:2\nALTER TABLE z ADD q int;\n"})
    assert ids(found, "flyway.conf") == ["NM-DB-010", "NM-DB-011"]
    assert [f["evidence"] for f in found if f["rule_id"] == "NM-DB-010"] == ["flyway.password= ********"]    # the password is never echoed
    assert ids(found).count("NM-DB-009") == 1
    assert ids(found, "db/changelog/changelog.xml") == ["NM-DB-001", "NM-DB-008"]
    assert ids(found, "db/lb.sql") == ["NM-DB-008"] and [f["line"] for f in found if f["file"] == "db/lb.sql"] == [5]


def test_sqlproj_post_deployment_script_is_checked(tmp_path):
    found = tree(tmp_path, {"Shop.Database/Script.PostDeployment.sql": "EXEC sp_addsrvrolemember 'app', 'sysadmin';\nTRUNCATE TABLE dbo.Staging;\n"})
    assert ids(found) == ["NM-DB-001", "NM-DB-003"]


def test_the_orchestrator_runs_it_with_the_iac_engine(tmp_path):
    from myelin_engine import orchestrator
    (tmp_path / "db" / "migration").mkdir(parents=True)
    (tmp_path / "db" / "migration" / "V1__x.sql").write_text("DROP TABLE users;")
    res = orchestrator.scan(str(tmp_path), repo="shop", engines=["iac"], use_external=False)
    assert any(f["rule_id"] == "NM-DB-001" for f in res["findings"])

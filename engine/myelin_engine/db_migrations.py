# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Database migration checks: what a schema change does to the data and to who can reach it.

Reads the migration scripts of Flyway (V1__name.sql, R__name.sql, flyway.conf), Liquibase (formatted SQL, XML and YAML
changelogs, liquibase.properties), SQL Server database projects and DACPAC pre/post-deployment scripts (*.sqlproj,
Script.PostDeployment.sql), Entity Framework migrations and plain SQL files in migration folders. No database
connection is needed.

Findings use engine "iac" (they are infrastructure as code and are gated with it) and rule ids NM-DB-*.
"""
import os
import re
from collections import defaultdict

SKIP = {".git", "node_modules", "bin", "obj", "target", "dist", "build", "vendor", ".venv", "venv", "__pycache__"}
MIGRATION_DIR = re.compile(r"(?i)(^|/)(db|database|migrations?|flyway|liquibase|changelogs?|sql|schema|dacpac|sqlproj)(/|$)")
FLYWAY_NAME = re.compile(r"^(V[\d._]+|R|U[\d._]+)__.+\.sql$", re.I)
SQL_EXT = (".sql",)
LIQUIBASE_EXT = (".xml", ".yaml", ".yml", ".json")

RULES = {
    "NM-DB-001": ("Migration destroys data (DROP / TRUNCATE)", "high", "CWE-693",
                  "Expand then contract: ship the new schema first, copy and verify the data, and drop the old table or column in "
                  "a later, separately approved release with a backup and a rollback."),
    "NM-DB-002": ("UPDATE or DELETE without a WHERE clause", "high", "CWE-1285",
                  "Add a WHERE clause, or if every row is meant, say so in the change request and run it in batches."),
    "NM-DB-003": ("Migration grants broad database privileges", "high", "CWE-269",
                  "Grant the narrowest role the application needs (not db_owner, sysadmin, GRANT ALL or PUBLIC); migrations should run "
                  "as a separate deployment identity."),
    "NM-DB-004": ("Credential written into a migration script", "critical", "CWE-798",
                  "Create logins and users from a secret store at deployment time; never commit a password (CREATE LOGIN ... PASSWORD, "
                  "IDENTIFIED BY)."),
    "NM-DB-005": ("Migration enables command execution or external access from the database", "high", "CWE-78",
                  "Remove xp_cmdshell, OPENROWSET/OPENDATASOURCE, linked-server or COPY ... PROGRAM from migrations; run such "
                  "work outside the database."),
    "NM-DB-006": ("Migration weakens a database security control", "medium", "CWE-693",
                  "Do not set TRUSTWORTHY ON, disable triggers or constraint checks, turn off encryption, auditing or row-level "
                  "security in a migration; if unavoidable, re-enable in the same script and record the approval."),
    "NM-DB-007": ("Schema change that can lock a large table", "medium", "CWE-400",
                  "Use online operations (SQL Server ONLINE = ON, PostgreSQL CREATE INDEX CONCURRENTLY, add a nullable column then "
                  "backfill in batches) or schedule a maintenance window."),
    "NM-DB-008": ("Liquibase change set has no rollback or ignores failures", "medium", "CWE-754",
                  "Add a rollback block (or rollback: empty with a note), and never set failOnError=false or runAlways on a change "
                  "that alters data."),
    "NM-DB-009": ("Two migrations share the same version", "high", "CWE-694",
                  "Give every versioned migration a unique version; duplicate versions make deployment order undefined or fail "
                  "after other environments have already applied one of them."),
    "NM-DB-010": ("Database password stored in migration tool configuration", "high", "CWE-798",
                  "Pass the password from the pipeline's secret store (environment variable or secret reference), not flyway.conf / "
                  "liquibase.properties."),
    "NM-DB-011": ("Migration tool allowed to wipe the database", "high", "CWE-693",
                  "Set cleanDisabled=true (Flyway) and do not give the pipeline the clean command outside throw-away environments."),
}

DROP = re.compile(r"(?is)\b(DROP\s+(TABLE|COLUMN|SCHEMA|DATABASE|VIEW)|ALTER\s+TABLE\s+[^;]*?\bDROP\s+(COLUMN|CONSTRAINT)|TRUNCATE\s+TABLE)\b")
DML_NO_WHERE = re.compile(r"(?is)\b(DELETE\s+FROM\s+[\w.\[\]\"`]+|UPDATE\s+[\w.\[\]\"`]+\s+SET\s+[^;]*?)\s*(;|$)")
GRANT = re.compile(r"(?is)\bGRANT\s+(ALL(\s+PRIVILEGES)?|CONTROL|ALTER\s+ANY\s+\w+)\b[^;]*|\bGRANT\b[^;]*?\bTO\s+PUBLIC\b|"
                   r"\bsp_addrolemember\s+['\"]?(db_owner|db_securityadmin)|\bALTER\s+ROLE\s+(db_owner|db_securityadmin)\s+ADD\s+MEMBER|"
                   r"\bsp_addsrvrolemember\b|\bALTER\s+SERVER\s+ROLE\s+(sysadmin|securityadmin)\s+ADD\s+MEMBER|\bWITH\s+GRANT\s+OPTION")
CRED = re.compile(r"(?is)\bCREATE\s+(LOGIN|USER|ROLE)\b[^;]*?\b(WITH\s+)?PASSWORD\s*=\s*N?'(?!\s*'|\$[({]|\{\{|<|%|:)[^']+'|"
                  r"\bIDENTIFIED\s+BY\s+'(?!\$[({]|\{\{|<)[^']+'|\bALTER\s+(LOGIN|USER)\b[^;]*?\bPASSWORD\s*=\s*N?'(?!\$[({]|\{\{|<)[^']+'")
EXEC = re.compile(r"(?i)\bxp_cmdshell\b|\bOPENROWSET\b|\bOPENDATASOURCE\b|\bsp_addlinkedserver\b|\bCOPY\s+[^;]*\bPROGRAM\b|\bsp_configure\s+'(xp_cmdshell|Ole Automation|Ad Hoc Distributed)|\bCREATE\s+ASSEMBLY\b[^;]*\bUNSAFE\b|\bLOAD_FILE\s*\(|\bINTO\s+(OUT|DUMP)FILE\b")
WEAKEN = re.compile(r"(?is)\bSET\s+TRUSTWORTHY\s+ON\b|\bDISABLE\s+TRIGGER\b|\bNOCHECK\s+CONSTRAINT\b|\bSET\s+ENCRYPTION\s+OFF\b|\bDROP\s+(SECURITY\s+POLICY|DATABASE\s+AUDIT|SERVER\s+AUDIT)\b|\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bsession_replication_role\s*=\s*'?replica|\bSET\s+FOREIGN_KEY_CHECKS\s*=\s*0")
LOCKING = re.compile(r"(?is)\bALTER\s+TABLE\s+[\w.\[\]\"`]+\s+ALTER\s+COLUMN\b(?![^;]*ONLINE)|\bALTER\s+TABLE\s+[\w.\"`]+\s+ALTER\s+COLUMN\s+\w+\s+(SET\s+DATA\s+)?TYPE\b|"
                     r"\bCREATE\s+(UNIQUE\s+)?(CLUSTERED\s+|NONCLUSTERED\s+)?INDEX\b(?![^;]*(CONCURRENTLY|ONLINE\s*=\s*ON))|\bALTER\s+TABLE\s+[\w.\"`]+\s+ADD\s+COLUMN\s+[^;]*\bNOT\s+NULL\b(?![^;]*\bDEFAULT\b)")
VERSION = re.compile(r"^(V[\d._]+)__", re.I)


def _f(rule, file, line, repo, evidence=""):
    title, sev, cwe, fix = RULES[rule]
    return {"engine": "iac", "rule_id": rule, "domain": "data", "category": "Database migration", "title": title, "severity": sev,
            "cwe": cwe, "repo": repo, "file": file, "line": line, "evidence": " ".join((evidence or "").split())[:200],
            "remediation": fix, "exposure": "internal"}


def _strip_sql_comments(text: str) -> str:
    """Blank out comments and string-free layout so rules match code only, keeping line numbers."""
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    return re.sub(r"--[^\n]*", blank, text)


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def check_sql(text: str, rel: str, repo: str) -> list[dict]:
    code = _strip_sql_comments(text)
    out, seen = [], set()

    def add(rule, m):
        key = (rule, _line(code, m.start()))
        if key not in seen:
            seen.add(key)
            out.append(_f(rule, rel, key[1], repo, text[m.start():m.end()]))
    for m in DROP.finditer(code):
        add("NM-DB-001", m)
    for m in DML_NO_WHERE.finditer(code):
        stmt = m.group(0)
        if not re.search(r"(?i)\bWHERE\b", stmt) and not re.search(r"(?i)^\s*UPDATE\s+[\w.\[\]\"`]+\s+SET\s+[^;]*\bFROM\b", stmt):
            add("NM-DB-002", m)
    for m in GRANT.finditer(code):
        add("NM-DB-003", m)
    for m in CRED.finditer(code):
        add("NM-DB-004", m)
    for m in EXEC.finditer(code):
        add("NM-DB-005", m)
    for m in WEAKEN.finditer(code):
        add("NM-DB-006", m)
    for m in LOCKING.finditer(code):
        add("NM-DB-007", m)
    return out


def check_liquibase(text: str, rel: str, repo: str) -> list[dict]:
    """Change sets of an XML, YAML or formatted-SQL changelog."""
    out = []
    if rel.lower().endswith(".sql"):
        blocks = re.split(r"(?m)^--\s*changeset\b", text)[1:]
        pos = 0
        for b in blocks:
            head = b.splitlines()[0] if b.splitlines() else ""
            ln = text.find(b[:40], pos)
            pos = max(pos, ln)
            line = _line(text, ln) if ln >= 0 else 1
            if not re.search(r"(?im)^--\s*rollback\b", b) and re.search(r"(?i)\b(DROP|ALTER|UPDATE|DELETE|INSERT|CREATE)\b", b):
                out.append(_f("NM-DB-008", rel, line, repo, "changeset" + head))
            if re.search(r"(?i)failOnError:\s*false|runAlways:\s*true", head):
                out.append(_f("NM-DB-008", rel, line, repo, head))
        return out + check_sql(text, rel, repo)
    sets = re.split(r"(?i)(?=<changeSet\b|-\s*changeSet:)", text)[1:]
    pos = 0
    for b in sets:
        ln = text.find(b[:40], pos)
        pos = max(pos, ln)
        line = _line(text, ln) if ln >= 0 else 1
        changes = re.search(r"(?i)dropTable|dropColumn|sql|update|delete|modifyDataType|addColumn|createTable|alter|insert", b)
        if changes and not re.search(r"(?i)<rollback|rollback:", b):
            out.append(_f("NM-DB-008", rel, line, repo, b.strip().splitlines()[0]))
        elif re.search(r"(?i)failOnError\s*[=:]\s*[\"']?false|runAlways\s*[=:]\s*[\"']?true", b):
            out.append(_f("NM-DB-008", rel, line, repo, b.strip().splitlines()[0]))
        b_nr = re.sub(r"(?is)<rollback\b.*?</rollback>", "", b)        # a rollback may drop what the change created
        m = re.search(r"(?i)<(dropTable|dropColumn|dropSchema|dropView)\b|\b(dropTable|dropColumn|dropSchema):", b_nr)
        if m:
            out.append(_f("NM-DB-001", rel, line, repo, m.group(0)))
        for sql in re.findall(r"(?is)<sql[^>]*>(.*?)</sql>", b) + re.findall(r"(?is)\bsql:\s*[|>]?-?\s*(.+?)(?:\n\s*-\s|\Z)", b):
            for f in check_sql(sql, rel, repo):
                f["line"] = line
                out.append(f)
    return out


def check_tool_config(text: str, rel: str, repo: str) -> list[dict]:
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if s.startswith(("#", "//", ";")):
            continue
        m = re.match(r"(?i)^(flyway\.)?(password|user\.password)\s*[=:]\s*(.+)$", s) or re.match(r"(?i)^(password)\s*[=:]\s*(.+)$", s)
        if m:
            v = m.groups()[-1].strip().strip("\"'")
            if v and not re.match(r"^\$\{?|^<|^\{\{|^env:|^\${env", v, re.I):
                out.append(_f("NM-DB-010", rel, i, repo, re.sub(r"=.*", "= ********", s)))
        if re.match(r"(?i)^(flyway\.)?cleanDisabled\s*[=:]\s*false\b", s):
            out.append(_f("NM-DB-011", rel, i, repo, s))
    return out


def check_duplicate_versions(files: list[str], repo: str) -> list[dict]:
    seen = defaultdict(list)
    for rel in files:
        m = VERSION.match(os.path.basename(rel))
        if m:
            seen[(os.path.dirname(rel), m.group(1).upper().replace("_", "."))].append(rel)
    return [_f("NM-DB-009", sorted(v)[1], 1, repo, "same version as " + os.path.basename(sorted(v)[0]))
            for v in seen.values() if len(v) > 1]


def _is_migration(rel: str, fn: str) -> bool:
    low = fn.lower()
    if FLYWAY_NAME.match(fn):
        return True
    if low.startswith(("script.postdeployment", "script.predeployment", "postdeployment", "predeployment")):
        return True
    return low.endswith(SQL_EXT) and bool(MIGRATION_DIR.search(rel))


def scan_path(root: str, repo: str = "local") -> list[dict]:
    out, versioned = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            low = fn.lower()
            try:
                if os.path.getsize(p) > 2_000_000:
                    continue
                if low in ("flyway.conf", "liquibase.properties", "liquibase.docker.properties") or low.endswith(".conf") and "flyway" in low:
                    out += check_tool_config(open(p, encoding="utf-8", errors="ignore").read(), rel, repo)
                    continue
                if low.endswith(SQL_EXT) and (_is_migration(rel, fn)):
                    text = open(p, encoding="utf-8", errors="ignore").read()
                    if re.match(r"(?i)\s*--\s*liquibase formatted sql", text):
                        out += check_liquibase(text, rel, repo)
                    else:
                        out += check_sql(text, rel, repo)
                    if FLYWAY_NAME.match(fn):
                        versioned.append(rel)
                elif low.endswith(LIQUIBASE_EXT) and (MIGRATION_DIR.search(rel) or re.search(r"(?i)changelog", low)):
                    text = open(p, encoding="utf-8", errors="ignore").read()
                    if re.search(r"(?i)databaseChangeLog", text):
                        out += check_liquibase(text, rel, repo)
            except OSError:
                continue
    return out + check_duplicate_versions(versioned, repo)

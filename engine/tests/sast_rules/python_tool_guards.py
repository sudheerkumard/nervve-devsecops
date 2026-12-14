import sqlite3
import urllib.request

import requests
import sqlparse

from .net import is_safe_url, validate_url

conn = sqlite3.connect("app.db")


def run_query_tool(sql):
    cur = conn.cursor()
    if not sql.strip().upper().startswith("SELECT"):
        raise ValueError("only SELECT is allowed")
    # ruleid: nervve.python.sql-checked-by-prefix-only
    cur.execute(sql)
    return cur.fetchall()


def create_table_tool(statement):
    cur = conn.cursor()
    if statement.lower().startswith("create table"):
        # ruleid: nervve.python.sql-checked-by-prefix-only
        cur.executescript(statement)


def run_query_tool_parsed(sql):
    cur = conn.cursor()
    statements = sqlparse.parse(sql)
    if len(statements) != 1 or statements[0].get_type() != "SELECT":
        raise ValueError("exactly one SELECT statement is allowed")
    # ok: nervve.python.sql-checked-by-prefix-only
    cur.execute(sql)


def load_file_tool(path, sql):
    cur = conn.cursor()
    if not path.startswith("/data/"):
        raise ValueError("outside the data folder")
    # ok: nervve.python.sql-checked-by-prefix-only
    cur.execute("SELECT body FROM files WHERE path = ?", (path,))


def fetch_tool(url):
    if not is_safe_url(url):
        raise ValueError("blocked address")
    # ruleid: nervve.python.url-checked-then-redirect-followed
    return requests.get(url, timeout=10).text


def fetch_tool_urllib(url):
    validate_url(url)
    # ruleid: nervve.python.url-checked-then-redirect-followed
    return urllib.request.urlopen(url, timeout=10).read()


def fetch_tool_no_redirects(url):
    if not is_safe_url(url):
        raise ValueError("blocked address")
    # ok: nervve.python.url-checked-then-redirect-followed
    return requests.get(url, timeout=10, allow_redirects=False).text


def cache_lookup(url, cache):
    if not is_safe_url(url):
        raise ValueError("blocked address")
    # ok: nervve.python.url-checked-then-redirect-followed
    return cache.get(url)

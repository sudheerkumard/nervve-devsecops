# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The reference corpus behind file-hash signatures (``signatures.py``) and snippet fingerprints (``snippet.py``).

One SQLite file holds three tables: the components (ecosystem, name, version, licence), the SHA-256 of every file of
each component, and the winnowed fingerprints of its source. It is built by ``scripts/build_corpus.py`` from package
registries or from installed packages and used read-only by the scanner. Where the file is absent the two features
report that no corpus is installed and find nothing; they never guess. Set ``MYELIN_CORPUS`` to use another path.
"""
from __future__ import annotations

import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS component(id INTEGER PRIMARY KEY, ecosystem TEXT, name TEXT, version TEXT, licence TEXT,
  files INTEGER DEFAULT 0, UNIQUE(ecosystem, name, version));
CREATE TABLE IF NOT EXISTS filehash(h BLOB, cid INTEGER);
CREATE INDEX IF NOT EXISTS filehash_h ON filehash(h);
CREATE TABLE IF NOT EXISTS fp(h INTEGER, cid INTEGER);
CREATE INDEX IF NOT EXISTS fp_h ON fp(h);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


def default_path() -> str:
    return os.environ.get("MYELIN_CORPUS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "component_corpus.sqlite")


def available(path: str | None = None) -> bool:
    p = path or default_path()
    return os.path.isfile(p) and os.path.getsize(p) > 0


class Corpus:
    def __init__(self, path: str | None = None, write: bool = False):
        self.path = path or default_path()
        if write:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            self.db = sqlite3.connect(self.path)
            self.db.executescript(SCHEMA)
        else:
            self.db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
        self._n = None

    def close(self):
        self.db.commit()
        self.db.close()

    # ---- writing
    def add_component(self, eco: str, name: str, version: str, licence: str | None) -> int | None:
        cur = self.db.execute("INSERT OR IGNORE INTO component(ecosystem, name, version, licence) VALUES (?,?,?,?)",
                              (eco, name, version, licence))
        if cur.rowcount == 0:
            return None                                   # already in the corpus
        return cur.lastrowid

    def add_files(self, cid: int, hashes: list[bytes]) -> None:
        self.db.executemany("INSERT INTO filehash(h, cid) VALUES (?,?)", [(h, cid) for h in set(hashes)])
        self.db.execute("UPDATE component SET files=? WHERE id=?", (len(set(hashes)), cid))

    def add_fingerprints(self, cid: int, fps: set[int]) -> None:
        self.db.executemany("INSERT INTO fp(h, cid) VALUES (?,?)", [(h, cid) for h in fps])

    # ---- reading
    def component_count(self) -> int:
        if self._n is None:
            self._n = max(1, self.db.execute("SELECT COUNT(*) FROM component").fetchone()[0])
        return self._n

    def component(self, cid: int) -> dict:
        r = self.db.execute("SELECT ecosystem, name, version, licence, files FROM component WHERE id=?", (cid,)).fetchone()
        return dict(zip(("ecosystem", "name", "version", "licence", "files"), r)) if r else {}

    def file_owners(self, hashes: list[bytes]) -> dict[bytes, list[int]]:
        out: dict[bytes, list[int]] = {}
        for i in range(0, len(hashes), 500):
            chunk = hashes[i:i + 500]
            q = "SELECT h, cid FROM filehash WHERE h IN (%s)" % ",".join("?" * len(chunk))
            for h, cid in self.db.execute(q, chunk):
                out.setdefault(bytes(h), []).append(cid)
        return out

    def fp_owners(self, fps: list[int]) -> dict[int, list[int]]:
        out: dict[int, list[int]] = {}
        for i in range(0, len(fps), 500):
            chunk = fps[i:i + 500]
            q = "SELECT h, cid FROM fp WHERE h IN (%s)" % ",".join("?" * len(chunk))
            for h, cid in self.db.execute(q, chunk):
                out.setdefault(h, []).append(cid)
        return out

    def stats(self) -> dict:
        c = self.db.execute
        return {"components": c("SELECT COUNT(*) FROM component").fetchone()[0], "files": c("SELECT COUNT(*) FROM filehash").fetchone()[0],
                "fingerprints": c("SELECT COUNT(*) FROM fp").fetchone()[0]}

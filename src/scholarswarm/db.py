"""SQLite storage shared by the ledger, memory, auth and run stores.

One file, WAL mode, one connection per thread. This suits a single service instance; the
scale-out path (Postgres + Redis) is described in docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS usage (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, run_id TEXT, user_id TEXT NOT NULL, task TEXT NOT NULL,
  model TEXT, provider TEXT, input_tokens INTEGER DEFAULT 0, output_tokens INTEGER DEFAULT 0,
  cost_usd REAL DEFAULT 0, latency_ms REAL DEFAULT 0, status TEXT NOT NULL,
  fallback_from TEXT, attempts INTEGER DEFAULT 1, error TEXT
);
CREATE INDEX IF NOT EXISTS usage_user_ts ON usage(user_id, ts);
CREATE TABLE IF NOT EXISTS guardrail_events (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, run_id TEXT, user_id TEXT, stage TEXT NOT NULL,
  engine TEXT NOT NULL, action TEXT NOT NULL, policy TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS api_keys (
  key_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
  created_at REAL NOT NULL, revoked INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS memories (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, namespace TEXT NOT NULL DEFAULT 'default',
  kind TEXT NOT NULL, content TEXT NOT NULL, provenance TEXT NOT NULL,
  created_at REAL NOT NULL, expires_at REAL
);
CREATE INDEX IF NOT EXISTS memories_owner ON memories(owner_id, namespace);
CREATE TABLE IF NOT EXISTS memory_grants (
  owner_id TEXT NOT NULL, namespace TEXT NOT NULL, grantee_id TEXT NOT NULL, created_at REAL NOT NULL,
  PRIMARY KEY (owner_id, namespace, grantee_id)
);
CREATE TABLE IF NOT EXISTS memory_audit (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL,
  owner_id TEXT, namespace TEXT, memory_id TEXT, allowed INTEGER NOT NULL, detail TEXT
);
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, question TEXT NOT NULL, status TEXT NOT NULL,
  created_at REAL NOT NULL, finished_at REAL, report_md TEXT, result_json TEXT, error TEXT
);
CREATE INDEX IF NOT EXISTS runs_user ON runs(user_id, created_at);
"""


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self._local = threading.local()
        self._memory_conn: sqlite3.Connection | None = None
        self._lock = threading.RLock()
        if self.path == ":memory:":
            # a single shared connection, serialised by the lock
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    @property
    def conn(self) -> sqlite3.Connection:
        if self._memory_conn is not None:
            return self._memory_conn
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=30000")
            self._local.conn = c
        return c

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, params).fetchall()

    def scalar(self, sql: str, params: tuple = ()):
        rows = self.query(sql, params)
        return rows[0][0] if rows else None

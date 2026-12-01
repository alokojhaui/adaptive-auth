import os
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL, created_at REAL NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0, consent_at REAL, consent_version TEXT);
CREATE TABLE IF NOT EXISTS sessions(
  sid_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS otps(
  challenge_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, code_hash TEXT NOT NULL,
  exp REAL NOT NULL, tries INTEGER NOT NULL DEFAULT 0, history_id INTEGER);
CREATE TABLE IF NOT EXISTS email_codes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, purpose TEXT NOT NULL,
  code_hash TEXT NOT NULL, exp REAL NOT NULL, tries INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, ts REAL NOT NULL,
  ip TEXT, country TEXT, device TEXT, action TEXT, risk REAL, reasons TEXT, result TEXT);
CREATE INDEX IF NOT EXISTS idx_hist_user ON history(user_id, ts);
"""

MIGRATIONS = [  # columns added after the first version: upgrades old databases in place
    ("users", "email_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "consent_at", "REAL"),
    ("users", "consent_version", "TEXT"),
]


class DB:
    def __init__(self, path):
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        self.lock = threading.Lock()
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.c.executescript(SCHEMA)
        for table, col, ddl in MIGRATIONS:
            have = {r["name"] for r in self.c.execute(f"PRAGMA table_info({table})")}
            if col not in have:
                self.c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        self.c.commit()

    def q(self, sql, args=(), one=False):
        with self.lock:
            rows = self.c.execute(sql, args).fetchall()
        return (rows[0] if rows else None) if one else rows

    def x(self, sql, args=()):
        with self.lock:
            cur = self.c.execute(sql, args)
            self.c.commit()
            return cur.lastrowid

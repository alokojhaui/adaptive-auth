"""SQLite storage: user profiles + decision log (swap for Redis/Postgres in prod)."""
import json
import math
import sqlite3
import threading
import time
from .features import hour_of


class Store:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS profiles(user_id TEXT PRIMARY KEY, data TEXT);
        CREATE TABLE IF NOT EXISTS decisions(
            id TEXT PRIMARY KEY, ts REAL, user_id TEXT, ip TEXT,
            event TEXT, features TEXT, ml REAL, rules REAL, score REAL,
            action TEXT, reasons TEXT, outcome TEXT);
        CREATE INDEX IF NOT EXISTS idx_ip_ts ON decisions(ip, ts);
        """)

    def get_profile(self, user_id):
        with self.lock:
            row = self.db.execute("SELECT data FROM profiles WHERE user_id=?", (user_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def save_profile(self, user_id, profile):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO profiles VALUES(?,?)", (user_id, json.dumps(profile)))
            self.db.commit()

    def ip_logins_last_hour(self, ip, now):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM decisions WHERE ip=? AND ts>?",
                                   (ip, now - 3600)).fetchone()[0]

    def save_decision(self, d):
        with self.lock:
            self.db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                            (d["id"], d["ts"], d["user_id"], d["ip"], json.dumps(d["event"]),
                             json.dumps(d["features"]), d["ml"], d["rules"], d["score"],
                             d["action"], json.dumps(d["reasons"])))
            self.db.commit()

    def get_decision(self, decision_id):
        with self.lock:
            row = self.db.execute("SELECT event, user_id, action FROM decisions WHERE id=?",
                                  (decision_id,)).fetchone()
        return {"event": json.loads(row[0]), "user_id": row[1], "action": row[2]} if row else None

    def delete_user(self, user_id):
        """Erase everything we hold about a user (right to erasure)."""
        with self.lock:
            self.db.execute("DELETE FROM profiles WHERE user_id=?", (user_id,))
            self.db.execute("DELETE FROM decisions WHERE user_id=?", (user_id,))
            self.db.commit()

    def purge_older_than(self, days):
        with self.lock:
            self.db.execute("DELETE FROM decisions WHERE ts<?", (time.time() - days * 86400,))
            self.db.commit()

    def set_outcome(self, decision_id, outcome):
        with self.lock:
            self.db.execute("UPDATE decisions SET outcome=? WHERE id=?", (outcome, decision_id))
            self.db.commit()


def apply_login(profile, event):
    """Create or update a profile after a trusted login."""
    h = math.radians(hour_of(event["ts"]) * 15.0)
    if profile is None:
        return {"devices": [event["device_id"]], "countries": [event["country"]],
                "home_lat": event["lat"], "home_lon": event["lon"],
                "last_ts": event["ts"], "last_lat": event["lat"], "last_lon": event["lon"],
                "created_ts": event["ts"], "hour_sin": math.sin(h), "hour_cos": math.cos(h)}
    if event["device_id"] not in profile["devices"]:
        profile["devices"].append(event["device_id"])
    if event["country"] not in profile["countries"]:
        profile["countries"].append(event["country"])
    profile.update(last_ts=event["ts"], last_lat=event["lat"], last_lon=event["lon"])
    profile["hour_sin"] = profile["hour_sin"] * 0.95 + math.sin(h)  # decayed circular mean
    profile["hour_cos"] = profile["hour_cos"] * 0.95 + math.cos(h)
    return profile

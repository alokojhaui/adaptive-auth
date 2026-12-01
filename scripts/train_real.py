"""Train from your REAL logged outcomes.

    python -m scripts.train_real            # archive new labels, then train if there is enough data
    python -m scripts.train_real --archive-only
    python -m scripts.train_real --force    # replace the model even if it is not better

Label sources (set by the app): human verdicts and "This wasn't me" (strong), email-code passed/failed
(good), allowed logins with no outcome (weak, down-weighted).  Blocked/challenged logins with no outcome
are skipped, because their true label is unknown (training on them would just copy your own rules).

The archive (data/training.db) stores ONLY numeric features + label + time: no email, IP or user id,
so it survives the RETENTION_DAYS purge. Mention this longer retention in your privacy notice.
"""
import argparse
import json
import os
import sqlite3

import numpy as np

from app.features import to_vector
from scripts.train_common import train_and_save

FRAUD = {"fraud_confirmed", "challenge_failed"}
LEGIT = {"legit_confirmed", "challenge_passed"}


def label_for(action, outcome):
    """-> (label, weight, source) or None to skip."""
    if outcome in FRAUD:
        return 1, 1.0, "strong" if outcome == "fraud_confirmed" else "challenge"
    if outcome in LEGIT:
        return 0, 1.0, "strong" if outcome == "legit_confirmed" else "challenge"
    if outcome is None and action == "allow":
        return 0, 0.3, "weak"          # undetected fraud hides in here, so trust it less
    return None


def archive(auth_db, archive_db):
    os.makedirs(os.path.dirname(archive_db) or ".", exist_ok=True)
    arc = sqlite3.connect(archive_db)
    arc.execute("CREATE TABLE IF NOT EXISTS samples(id TEXT PRIMARY KEY, ts REAL, features TEXT, "
                "label INTEGER, weight REAL, source TEXT)")
    added = 0
    if os.path.exists(auth_db):
        src = sqlite3.connect(auth_db)
        for did, ts, feats, action, outcome in src.execute("SELECT id, ts, features, action, outcome FROM decisions"):
            lab = label_for(action, outcome)
            if lab:
                arc.execute("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?)", (did, ts, feats, *lab))
                added += 1
        src.close()
    arc.commit()
    return arc, added


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--auth-db", default=os.getenv("AUTH_DB", "data/auth.db"))
    ap.add_argument("--archive", default="data/training.db")
    ap.add_argument("--archive-only", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--min-total", type=int, default=500)
    ap.add_argument("--min-fraud", type=int, default=30)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)

    arc, added = archive(a.auth_db, a.archive)
    rows = arc.execute("SELECT ts, features, label, weight, source FROM samples").fetchall()
    by = {}
    for r in rows:
        by[r[4]] = by.get(r[4], 0) + 1
    print(f"Archive updated ({added} rows refreshed). Label sources in archive: {by or 'none'}")
    if a.archive_only or not rows:
        return False
    X = np.array([to_vector(json.loads(r[1])) for r in rows], float)
    kw = {"out": a.out} if a.out else {}
    return train_and_save(X, [r[2] for r in rows], [r[0] for r in rows], [r[3] for r in rows],
                          "real", force=a.force, min_total=a.min_total, min_fraud=a.min_fraud, **kw)


if __name__ == "__main__":
    main()

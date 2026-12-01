"""Train from a login dataset in CSV form (e.g. a public risk-based-authentication dataset).

    python -m scripts.train_from_csv my_logins.csv --name "public RBA dataset"

REQUIRED columns (rename/convert your dataset's columns to these first):
  user_id        any text/number identifying the account
  timestamp      unix seconds (e.g. 1700000000) or ISO time (2024-05-01T10:30:00)
  country        2-letter country code of the login
  lat, lon       approximate location of the login (look up from IP with GeoLite2 if needed)
  device_id      any text identifying the device/browser
  label          1 = attack / account takeover, 0 = genuine login
OPTIONAL columns (default 0): is_proxy (0/1), failed_attempts, ip_reputation (0..1), ip_logins_1h

The file is REPLAYED in time order per user, building each login's features only from that user's
PAST genuine logins (no peeking at the future), exactly like the live service does.
"""
import argparse
import csv
from datetime import datetime

import numpy as np

from app.features import build_features, to_vector
from app.store import apply_login
from scripts.train_common import train_and_save


def to_ts(v):
    try:
        return float(v)
    except ValueError:
        return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()


def replay(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        rd = csv.DictReader(f)
        need = {"user_id", "timestamp", "country", "lat", "lon", "device_id", "label"}
        missing = need - set(rd.fieldnames or [])
        if missing:
            raise SystemExit(f"CSV is missing required columns: {sorted(missing)}")
        for r in rd:
            rows.append(r)
    rows.sort(key=lambda r: to_ts(r["timestamp"]))
    profiles, X, y, ts = {}, [], [], []
    for r in rows:
        ev = {"ts": to_ts(r["timestamp"]), "device_id": r["device_id"], "country": r["country"],
              "lat": float(r["lat"]), "lon": float(r["lon"]),
              "is_proxy": bool(int(float(r.get("is_proxy") or 0))),
              "failed_attempts_10m": float(r.get("failed_attempts") or 0),
              "ip_reputation": float(r.get("ip_reputation") or 0),
              "ip_logins_1h": float(r.get("ip_logins_1h") or 0)}
        uid, label = r["user_id"], int(float(r["label"]))
        X.append(to_vector(build_features(ev, profiles.get(uid))))
        y.append(label)
        ts.append(ev["ts"])
        if label == 0:                      # only genuine logins build trust, like in production
            profiles[uid] = apply_login(profiles.get(uid), ev)
    return np.array(X, float), np.array(y), np.array(ts)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--name", default="csv dataset", help="shown in the app footer as the data source")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--min-total", type=int, default=500)
    ap.add_argument("--min-fraud", type=int, default=30)
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    X, y, ts = replay(a.csv)
    kw = {"out": a.out} if a.out else {}
    return train_and_save(X, y, ts, np.ones(len(y)), a.name, force=a.force,
                          min_total=a.min_total, min_fraud=a.min_fraud, **kw)


if __name__ == "__main__":
    main()

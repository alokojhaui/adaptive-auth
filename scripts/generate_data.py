"""Synthetic login data (legit users + fraud) so the model can be bootstrapped.

IMPORTANT: this is a stand-in. Replace with your real logged decisions
(`decisions` table + `outcome` labels) as soon as you have them.
"""
import math
import numpy as np
from app.features import build_features, to_vector, FEATURES

CITIES = [("IN", 28.61, 77.21), ("IN", 19.07, 72.88), ("IN", 25.59, 85.14), ("GB", 51.5, -0.12),
          ("US", 40.71, -74.0), ("DE", 52.52, 13.4), ("SG", 1.35, 103.82), ("AU", -33.87, 151.21),
          ("BR", -23.55, -46.63), ("NG", 6.52, 3.38), ("RU", 55.75, 37.62), ("VN", 21.03, 105.85)]


def _profile(rng, ts):
    c = CITIES[rng.integers(len(CITIES))]
    th = rng.uniform(0, 24)
    h = math.radians(th * 15)
    return {"devices": [f"d{rng.integers(1e9)}" for _ in range(rng.integers(1, 4))],
            "countries": [c[0]], "home_lat": c[1], "home_lon": c[2],
            "last_ts": ts - rng.uniform(2, 72) * 3600, "last_lat": c[1], "last_lon": c[2],
            "created_ts": ts - rng.uniform(1, 900) * 86400,
            "hour_sin": math.sin(h) * 5, "hour_cos": math.cos(h) * 5}, th


def _other_city(rng, country):
    while True:
        c = CITIES[rng.integers(len(CITIES))]
        if c[0] != country:
            return c


def make_sample(rng, fraud: bool):
    ts = float(rng.integers(1_700_000_000, 1_760_000_000))
    p, th = _profile(rng, ts)
    home = p["countries"][0]
    dev_known = p["devices"][0]
    new_dev = f"d{rng.integers(1e9)}"
    base = dict(ts=ts, country=home, lat=p["home_lat"] + rng.normal(0, .2), lon=p["home_lon"] + rng.normal(0, .2),
                device_id=dev_known, is_proxy=False)
    hr_usual = (th + rng.normal(0, 2)) % 24
    set_hour = lambda e, h: e.update(ts=math.floor(ts / 86400) * 86400 + h * 3600)

    if not fraud:
        r = rng.random()
        e = dict(base, failed_attempts_10m=rng.poisson(0.2), ip_reputation=rng.beta(1, 12),
                 ip_logins_1h=rng.poisson(1.5))
        set_hour(e, hr_usual)
        if r < 0.82:
            e["is_proxy"] = rng.random() < 0.04
        elif r < 0.92:
            e["device_id"] = new_dev                                  # new phone/laptop
        elif r < 0.97:                                                # genuine travel
            c = _other_city(rng, home)
            e.update(country=c[0], lat=c[1], lon=c[2], device_id=new_dev if rng.random() < .6 else dev_known)
            p["last_ts"] = e["ts"] - rng.uniform(14, 200) * 3600
        else:                                                         # privacy-minded user on VPN
            c = _other_city(rng, home)
            e.update(country=c[0], lat=c[1], lon=c[2], is_proxy=True, ip_reputation=rng.beta(3, 5))
    else:
        r = rng.random()
        if r < 0.55:   # blatant credential stuffing / ATO
            c = _other_city(rng, home)
            e = dict(base, country=c[0], lat=c[1], lon=c[2], device_id=new_dev, is_proxy=rng.random() < .55,
                     failed_attempts_10m=rng.poisson(3.5), ip_reputation=rng.beta(5, 2),
                     ip_logins_1h=rng.poisson(25))
            set_hour(e, rng.uniform(0, 24))
            p["last_ts"] = e["ts"] - rng.uniform(.2, 10) * 3600
        elif r < 0.85:  # moderate
            c = _other_city(rng, home)
            e = dict(base, country=c[0], lat=c[1], lon=c[2], device_id=new_dev, is_proxy=rng.random() < .5,
                     failed_attempts_10m=rng.poisson(1), ip_reputation=rng.beta(3, 4), ip_logins_1h=rng.poisson(6))
            set_hour(e, rng.uniform(0, 24))
            p["last_ts"] = e["ts"] - rng.uniform(1, 40) * 3600
        else:           # stealthy: same country via residential proxy, near usual hour
            e = dict(base, device_id=dev_known if rng.random() < .3 else new_dev, is_proxy=rng.random() < .3,
                     failed_attempts_10m=rng.poisson(.5), ip_reputation=rng.beta(2, 6), ip_logins_1h=rng.poisson(3))
            set_hour(e, hr_usual)
    e["failed_attempts_10m"] = int(e["failed_attempts_10m"])
    e["ip_logins_1h"] = int(e["ip_logins_1h"])
    return to_vector(build_features(e, p))


def generate(n=30000, fraud_rate=0.08, seed=42):
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < fraud_rate).astype(int)
    X = np.array([make_sample(rng, bool(v)) for v in y], dtype=float)
    return X, y

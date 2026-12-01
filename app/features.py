"""Turn a raw login event + the user's stored profile into ML features.

The SAME function is used for training-data generation, offline training and
live scoring, which prevents train/serve skew.
"""
import math

FEATURES = [
    "is_new_device",        # device never seen for this user
    "is_new_country",       # country never seen for this user
    "km_from_home",         # distance from the user's home location
    "travel_speed_kmh",     # implied speed since last login (impossible travel)
    "hour_deviation",       # hours away from the user's usual login hour
    "failed_attempts_10m",  # failed passwords for this account, last 10 min
    "ip_logins_1h",         # login attempts from this IP, last hour (velocity)
    "ip_reputation",        # 0 = clean .. 1 = known bad (from a threat feed)
    "is_proxy",             # VPN / proxy / Tor
    "account_age_days",
    "hours_since_last_login",
]


def haversine(lat1, lon1, lat2, lon2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def hour_of(ts):
    return (ts % 86400) / 3600.0


def circ_diff(a, b):
    d = abs(a - b) % 24
    return min(d, 24 - d)


def build_features(event: dict, profile: dict | None) -> dict:
    """event keys: ts, device_id, country, lat, lon, ip_reputation, is_proxy,
    failed_attempts_10m, ip_logins_1h.   profile: see store.apply_login."""
    f = {
        "failed_attempts_10m": float(event.get("failed_attempts_10m", 0)),
        "ip_logins_1h": float(event.get("ip_logins_1h", 0)),
        "ip_reputation": float(event.get("ip_reputation", 0.0)),
        "is_proxy": float(bool(event.get("is_proxy", False))),
    }
    if profile is None:  # cold start: no history, so deviation features are neutral
        f.update(is_new_device=0.0, is_new_country=0.0, km_from_home=0.0,
                 travel_speed_kmh=0.0, hour_deviation=0.0,
                 account_age_days=0.0, hours_since_last_login=0.0)
    else:
        hrs = max((event["ts"] - profile["last_ts"]) / 3600.0, 0.05)
        km_last = haversine(profile["last_lat"], profile["last_lon"], event["lat"], event["lon"])
        typical = (math.degrees(math.atan2(profile["hour_sin"], profile["hour_cos"])) % 360) / 15.0
        f.update(
            is_new_device=float(event["device_id"] not in profile["devices"]),
            is_new_country=float(event["country"] not in profile["countries"]),
            km_from_home=haversine(profile["home_lat"], profile["home_lon"], event["lat"], event["lon"]),
            travel_speed_kmh=min(km_last / hrs, 5000.0),
            hour_deviation=circ_diff(hour_of(event["ts"]), typical),
            account_age_days=(event["ts"] - profile["created_ts"]) / 86400.0,
            hours_since_last_login=min(hrs, 24 * 60),
        )
    return f


def to_vector(f: dict):
    return [f[name] for name in FEATURES]

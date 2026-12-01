"""Fire sample logins at a running server:  python -m scripts.demo"""
import json
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"


def post(path, body):
    req = urllib.request.Request(BASE + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req).read())


home = dict(user_id="asha", ip="49.36.10.5", device_id="asha-phone", country="IN", lat=25.87, lon=86.6)
scenarios = {
    "1. First login (enrolls profile)": home,
    "2. Normal login, same device": home,
    "3. New device, same city": dict(home, device_id="asha-new-laptop"),
    "4. Attack: foreign IP, proxy, 6 failures": dict(home, ip="185.220.1.9", device_id="unknown-x", country="RU",
                                                    lat=55.75, lon=37.62, is_proxy=True,
                                                    failed_attempts_10m=6, ip_reputation=0.9),
    "5. Blocklisted IP": dict(home, ip="45.9.9.9", ip_reputation=0.99),
}
for name, body in scenarios.items():
    r = post("/v1/assess", body)
    print(f"{name}\n   -> {r['action'].upper():8} risk={r['risk_score']}  ml={r['ml_score']}  "
          f"rules={r['rule_score']}  {r['reasons']}")

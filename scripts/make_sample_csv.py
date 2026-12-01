"""Writes sample_logins.csv: a SYNTHETIC example of the CSV format train_from_csv expects.
Use it to check the pipeline works. Do not treat results as real-world performance.

    python -m scripts.make_sample_csv
"""
import csv
import random

random.seed(7)
CITIES = [("IN", 28.61, 77.21), ("IN", 19.07, 72.88), ("GB", 51.5, -0.12), ("US", 40.71, -74.0),
          ("DE", 52.52, 13.4), ("SG", 1.35, 103.82), ("RU", 55.75, 37.62), ("NG", 6.52, 3.38)]
t0 = 1_700_000_000
rows = []
for u in range(300):
    home = random.choice(CITIES[:6])
    devices = [f"d{u}-{i}" for i in range(2)]
    for k in range(14):
        ts = t0 + k * 2 * 86400 + random.randint(8, 20) * 3600
        if random.random() < 0.07:    # attack
            c = random.choice([x for x in CITIES if x[0] != home[0]])
            rows.append([u, ts + 1800, c[0], c[1], c[2], f"x{random.randint(1, 10**6)}", int(random.random() < .6),
                         random.choice([0, 3, 5, 8]), round(random.uniform(.4, 1), 2), random.randint(1, 40), 1])
        else:
            rows.append([u, ts, home[0], home[1] + random.gauss(0, .1), home[2] + random.gauss(0, .1),
                         random.choice(devices), int(random.random() < .04), random.choice([0, 0, 0, 1]),
                         round(random.uniform(0, .2), 2), random.randint(0, 3), 0])
with open("sample_logins.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["user_id", "timestamp", "country", "lat", "lon", "device_id", "is_proxy", "failed_attempts",
                "ip_reputation", "ip_logins_1h", "label"])
    w.writerows(rows)
print("wrote sample_logins.csv with", len(rows), "rows")

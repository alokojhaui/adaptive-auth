"""Explainable weighted rules. Also the fail-safe when the ML model is missing."""


def rule_score(f: dict):
    score, reasons = 0.0, []

    def add(w, why):
        nonlocal score
        score += w
        reasons.append(why)

    if f["is_new_device"]:
        add(0.15, "new device")
    if f["is_new_country"]:
        add(0.20, "new country")
    if f["travel_speed_kmh"] > 900:
        add(0.35, "impossible travel")
    if f["failed_attempts_10m"] >= 5:
        add(0.25, "many failed attempts")
    elif f["failed_attempts_10m"] >= 3:
        add(0.10, "several failed attempts")
    if f["ip_logins_1h"] >= 20:
        add(0.25, "high login velocity from IP")
    if f["ip_reputation"] > 0.8:
        add(0.30, "IP has bad reputation")
    elif f["ip_reputation"] > 0.5:
        add(0.10, "IP has suspicious reputation")
    if f["is_proxy"]:
        add(0.10, "VPN/proxy in use")
    if f["hour_deviation"] > 6:
        add(0.10, "unusual login hour")
    return min(score, 1.0), reasons

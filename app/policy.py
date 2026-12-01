import os

LOW = float(os.getenv("RISK_LOW", 0.30))    # below -> allow
HIGH = float(os.getenv("RISK_HIGH", 0.70))  # at/above -> block
ML_WEIGHT = float(os.getenv("ML_WEIGHT", 0.75))


def blend(ml, rules):
    """Hybrid score. If ML is unavailable we fall back to rules only."""
    return rules if ml is None else ML_WEIGHT * ml + (1 - ML_WEIGHT) * rules


def decide(score, f):
    if f["ip_reputation"] >= 0.95:           # hard override
        return "block"
    if score >= HIGH:
        return "block"
    if score >= LOW:
        return "step_up"                      # OTP / push approval / email link
    # guardrail: never silently allow impossible travel from an unknown device/country
    if f["travel_speed_kmh"] > 900 and (f["is_new_device"] or f["is_new_country"]):
        return "step_up"
    return "allow"

import os
import time
import uuid
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .features import build_features
from .model import RiskModel
from .policy import blend, decide
from .rules import rule_score
from .store import Store, apply_login

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AssessRequest(BaseModel):
    user_id: str
    ip: str
    device_id: str
    country: str
    lat: float
    lon: float
    ip_reputation: float = 0.0          # from your threat-intel feed
    is_proxy: bool = False
    failed_attempts_10m: int = 0
    ts: Optional[float] = None


class FeedbackRequest(BaseModel):
    decision_id: str
    outcome: Literal["challenge_passed", "challenge_failed", "fraud_confirmed", "legit_confirmed"]


def create_app(db_path=None, model_path=None) -> FastAPI:
    app = FastAPI(title="Adaptive Authentication Risk Service")
    store = Store(db_path or os.getenv("AUTH_DB", os.path.join(ROOT, "auth.db")))
    store.purge_older_than(int(os.getenv("RETENTION_DAYS") or 90))   # data minimisation
    model = RiskModel(model_path or os.getenv("MODEL_PATH", os.path.join(ROOT, "models", "risk_model.joblib")))

    @app.get("/health")
    def health():
        return {"status": "ok", "ml_model_loaded": model.ready, "model_meta": model.meta}

    @app.post("/v1/assess")
    def assess(req: AssessRequest):
        now = req.ts or time.time()
        event = req.model_dump()
        event["ts"] = now
        event["ip_logins_1h"] = store.ip_logins_last_hour(req.ip, now)

        profile = store.get_profile(req.user_id)
        f = build_features(event, profile)
        r_score, reasons = rule_score(f)

        try:
            ml = model.predict(f) if model.ready else None
        except Exception:                    # fail-safe: never break login on ML error
            ml = None

        score = blend(ml, r_score)
        action = decide(score, f)
        if f["ip_reputation"] >= 0.95:
            reasons.append("IP on blocklist")

        decision_id = uuid.uuid4().hex
        store.save_decision(dict(id=decision_id, ts=now, user_id=req.user_id, ip=req.ip, event=event,
                                 features=f, ml=ml if ml is not None else -1, rules=r_score,
                                 score=score, action=action, reasons=reasons))
        if action == "allow":                # trusted login -> learn the profile
            store.save_profile(req.user_id, apply_login(profile, event))

        return {"decision_id": decision_id, "action": action, "risk_score": round(score, 4),
                "ml_score": None if ml is None else round(ml, 4), "rule_score": round(r_score, 4),
                "reasons": reasons, "first_login": profile is None}

    @app.post("/v1/feedback")
    def feedback(req: FeedbackRequest):
        d = store.get_decision(req.decision_id)
        if not d:
            raise HTTPException(404, "unknown decision_id")
        store.set_outcome(req.decision_id, req.outcome)   # labels for retraining
        if req.outcome in ("challenge_passed", "legit_confirmed"):
            store.save_profile(d["user_id"], apply_login(store.get_profile(d["user_id"]), d["event"]))
        return {"ok": True}

    @app.delete("/v1/users/{user_id}")
    def delete_user(user_id: str):
        store.delete_user(user_id)
        return {"ok": True}

    return app


def _default_app():
    return create_app()


def __getattr__(name):  # lazy: `uvicorn app.main:app` works, importing the module in tests doesn't open a DB
    if name == "app":
        return create_app()
    raise AttributeError(name)

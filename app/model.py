import os
import joblib
import numpy as np
from .features import FEATURES, to_vector


class RiskModel:
    def __init__(self, path: str):
        self.path = path
        self.model = None
        self.meta = {}
        if os.path.exists(path):
            blob = joblib.load(path)
            self.model = blob["model"]
            self.meta = blob.get("meta", {})
            assert blob["features"] == FEATURES, "model/feature mismatch: retrain"

    @property
    def ready(self):
        return self.model is not None

    def predict(self, f: dict) -> float:
        x = np.array([to_vector(f)], dtype=float)
        return float(self.model.predict_proba(x)[0, 1])

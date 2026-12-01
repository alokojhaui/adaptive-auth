"""Train the ML risk model.  Run from project root:  python -m scripts.train"""
import os
import time
import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score, average_precision_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split

from app.features import FEATURES
from scripts.generate_data import generate

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models", "risk_model.joblib")


def main():
    X, y = generate()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, stratify=y, random_state=0)
    model = HistGradientBoostingClassifier(max_depth=5, learning_rate=0.08, max_iter=250,
                                           l2_regularization=1.0, random_state=0)
    model.fit(Xtr, ytr)
    p = model.predict_proba(Xte)[:, 1]
    auc, ap = roc_auc_score(yte, p), average_precision_score(yte, p)
    print(f"ROC-AUC {auc:.3f} | PR-AUC {ap:.3f}")
    for t in (0.3, 0.7):
        pr, rc, _, _ = precision_recall_fscore_support(yte, p >= t, average="binary", zero_division=0)
        print(f"threshold {t}: precision {pr:.3f} recall {rc:.3f} "
              f"| legit users flagged {(p[yte == 0] >= t).mean():.2%}")
    meta = {"trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "roc_auc": round(auc, 4),
            "pr_auc": round(ap, 4), "data": "synthetic", "n_train": int(len(ytr))}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    joblib.dump({"model": model, "features": FEATURES, "meta": meta}, OUT)
    print("saved", OUT)


if __name__ == "__main__":
    main()

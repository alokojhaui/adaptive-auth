"""Shared training/evaluation used by train_real.py and train_from_csv.py."""
import os
import shutil
import time

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, roc_auc_score

from app.features import FEATURES

MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models", "risk_model.joblib")


def new_model():
    return HistGradientBoostingClassifier(max_depth=4, max_iter=200, learning_rate=0.08,
                                          l2_regularization=1.0, random_state=0)


def report(name, y, p):
    ap = average_precision_score(y, p)
    auc = roc_auc_score(y, p)
    print(f"  {name:8} PR-AUC {ap:.3f} | ROC-AUC {auc:.3f}")
    for t in (0.3, 0.7):
        pr, rc, _, _ = precision_recall_fscore_support(y, p >= t, average="binary", zero_division=0)
        print(f"           @{t}: precision {pr:.2f} recall {rc:.2f} | good users flagged {(p[y == 0] >= t).mean():.1%}")
    return ap


def train_and_save(X, y, ts, w, source, out=MODEL_PATH, force=False, min_total=500, min_fraud=30):
    X, y, ts, w = (np.asarray(a) for a in (X, y, ts, w))
    n, fraud = len(y), int(y.sum())
    print(f"{n} labelled rows, {fraud} fraud ({fraud / max(n, 1):.1%})")
    if n < min_total or fraud < min_fraud or (n - fraud) < min_fraud:
        print(f"Not enough data yet (need >= {min_total} rows and >= {min_fraud} of EACH class). "
              "Keep your current model and collect more labels.")
        return False
    order = np.argsort(ts, kind="stable")                    # TIME-BASED split: train on past, test on newest 20%
    X, y, w = X[order], y[order], w[order]
    cut = int(n * 0.8)
    Xtr, Xte, ytr, yte, wtr = X[:cut], X[cut:], y[:cut], y[cut:], w[:cut]
    if yte.sum() < 3 or (len(yte) - yte.sum()) < 3:
        print("The newest 20% of data has too few examples of one class to test fairly. Collect more data.")
        return False
    cand = new_model().fit(Xtr, ytr, sample_weight=wtr)
    print("Held-out evaluation on the NEWEST 20% of data:")
    ap_new = report("new", yte, cand.predict_proba(Xte)[:, 1])
    ap_old = None
    if os.path.exists(out):
        try:
            blob = joblib.load(out)
            if blob["features"] == FEATURES:
                ap_old = report("current", yte, blob["model"].predict_proba(Xte)[:, 1])
        except Exception as e:
            print("  (could not evaluate current model:", e, ")")
    if ap_old is not None and ap_new < ap_old and not force:
        print(f"\nNew model is NOT better (PR-AUC {ap_new:.3f} < {ap_old:.3f}). Keeping the current model. "
              "Use --force to replace it anyway.")
        return False
    final = new_model().fit(X, y, sample_weight=w)            # refit on everything for deployment
    if os.path.exists(out):
        shutil.copy(out, out.replace(".joblib", ".prev.joblib"))  # rollback copy
    os.makedirs(os.path.dirname(out), exist_ok=True)
    meta = {"trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "data": source, "n_train": int(n),
            "holdout_pr_auc": round(float(ap_new), 4)}
    joblib.dump({"model": final, "features": FEATURES, "meta": meta}, out)
    print(f"\nSaved {out}  (data source recorded as '{source}'). Restart the app to load it.")
    return True

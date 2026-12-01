"""Retrain on REAL logged decisions + feedback labels:  python -m scripts.retrain_from_db [auth.db]

Labels: fraud_confirmed / challenge_failed -> 1 ; challenge_passed / legit_confirmed -> 0 ;
no outcome on an 'allow' -> 0 (weak label; review before trusting).  Blocked/stepped-up rows
without feedback are skipped (unknown truth) to avoid training on your own decisions.
"""
import json
import sqlite3
import sys
import time
import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split
from app.features import FEATURES, to_vector
from scripts.train import OUT

db = sqlite3.connect(sys.argv[1] if len(sys.argv) > 1 else "auth.db")
X, y = [], []
for feats, action, outcome in db.execute("SELECT features, action, outcome FROM decisions"):
    if outcome in ("fraud_confirmed", "challenge_failed"):
        label = 1
    elif outcome in ("challenge_passed", "legit_confirmed") or (outcome is None and action == "allow"):
        label = 0
    else:
        continue
    X.append(to_vector(json.loads(feats)))
    y.append(label)
X, y = np.array(X, float), np.array(y)
print(f"{len(y)} labelled rows, {int(y.sum())} fraud")
if y.sum() < 50 or (y == 0).sum() < 50:
    sys.exit("Not enough labelled data yet (need >=50 of each class). Keep the synthetic model for now.")
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, stratify=y, random_state=0)
m = HistGradientBoostingClassifier(max_depth=4, max_iter=200, random_state=0).fit(Xtr, ytr)
auc = roc_auc_score(yte, m.predict_proba(Xte)[:, 1])
print(f"holdout ROC-AUC {auc:.3f}")
joblib.dump({"model": m, "features": FEATURES, "meta": {"trained_at": time.strftime("%F %T"),
             "roc_auc": round(auc, 4), "data": "real", "n_train": int(len(ytr))}}, OUT)
print("saved", OUT)

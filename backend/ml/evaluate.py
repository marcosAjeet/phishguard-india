"""
Automated Holdout Evaluation Harness (Stratified 5-Fold Cross-Validation)
Computes Accuracy, Precision, Recall, F1, PR-AUC, ROC-AUC, Brier Score, FPR,
and Per-Subtype F1 on Gold datasets, writing data/gold/eval_report.json.
"""
import csv
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold

from app.services.ml_models import (
    build_text_pipeline,
    build_url_classifier,
    extract_url_features,
)


def _compute_binary_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float = 0.5) -> Dict:
    preds = (probs >= threshold).astype(int)
    neg_mask = y_true == 0
    fp = int(np.sum((preds == 1) & neg_mask))
    tn = int(np.sum((preds == 0) & neg_mask))
    fpr = float(fp / max(fp + tn, 1))
    return {
        "samples": int(len(y_true)),
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
        "brier_score": round(float(brier_score_loss(y_true, probs)), 4),
        "false_positive_rate": round(fpr, 4),
    }


def evaluate_models(project_root: Path, n_splits: int = 5) -> Dict:
    gold_dir = project_root / "data" / "gold"
    msg_csv = gold_dir / "training_messages.csv"
    url_csv = gold_dir / "training_urls.csv"

    # 1. URL Stratified 5-Fold Holdout Evaluation
    url_rows = list(csv.DictReader(url_csv.open("r", encoding="utf-8", newline="")))
    X_url = np.array([extract_url_features(r["url"]) for r in url_rows])
    y_url = np.array([int(r["binary_target"]) for r in url_rows])
    url_oof_probs = np.zeros(len(y_url), dtype=float)

    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    for train_idx, test_idx in skf.split(X_url, y_url):
        clf = CalibratedClassifierCV(build_url_classifier(), cv=3, method="sigmoid")
        clf.fit(X_url[train_idx], y_url[train_idx])
        url_oof_probs[test_idx] = clf.predict_proba(X_url[test_idx])[:, 1]

    url_metrics = _compute_binary_metrics(y_url, url_oof_probs)

    # 2. Message NLP Stratified 5-Fold Holdout Evaluation
    msg_rows = list(csv.DictReader(msg_csv.open("r", encoding="utf-8", newline="")))
    texts = [r["text"] for r in msg_rows]
    subtypes = [r.get("scam_subtype", "unknown") for r in msg_rows]
    y_msg = np.array([int(r["binary_target"]) for r in msg_rows])
    msg_oof_probs = np.zeros(len(y_msg), dtype=float)

    for train_idx, test_idx in skf.split(texts, y_msg):
        X_tr = [texts[i] for i in train_idx]
        X_te = [texts[i] for i in test_idx]
        pipe = build_text_pipeline()
        pipe.fit(X_tr, y_msg[train_idx])
        msg_oof_probs[test_idx] = pipe.predict_proba(X_te)[:, 1]

    msg_metrics = _compute_binary_metrics(y_msg, msg_oof_probs)

    # Per-scam-subtype recall / F1 (on threat rows against oof binary decision)
    msg_preds = (msg_oof_probs >= 0.5).astype(int)
    subtype_buckets: Dict[str, List[int]] = defaultdict(list)
    for i, st in enumerate(subtypes):
        subtype_buckets[st].append(i)

    subtype_metrics = []
    for st, idxs in sorted(subtype_buckets.items()):
        yt = y_msg[idxs]
        yp = msg_preds[idxs]
        if st == "benign":
            specificity = float(np.mean(yp == 0))
            subtype_metrics.append({
                "scam_subtype": st,
                "support": len(idxs),
                "accuracy": round(specificity, 4),
            })
        else:
            rec = float(np.mean(yp == yt))
            subtype_metrics.append({
                "scam_subtype": st,
                "support": len(idxs),
                "recall": round(rec, 4),
            })

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "cv_folds": n_splits,
        "url_model": url_metrics,
        "message_model": msg_metrics,
        "subtype_breakdown": subtype_metrics,
        "promotion_gate": {
            "min_pr_auc": 0.85,
            "max_fpr": 0.10,
            "passed": (
                url_metrics["pr_auc"] >= 0.85
                and msg_metrics["pr_auc"] >= 0.85
                and url_metrics["false_positive_rate"] <= 0.10
                and msg_metrics["false_positive_rate"] <= 0.10
            ),
        },
    }
    (gold_dir / "eval_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent.parent
    rep = evaluate_models(root)
    print(json.dumps(rep, indent=2))

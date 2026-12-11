"""Reproducible scikit-learn anomaly detection and supervised threat classification."""

import pickle
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler


@dataclass(slots=True)
class SklearnTrainResult:
    metrics: dict[str, Any]
    hyperparameters: dict[str, Any]
    artifact_bytes: bytes
    scoring_kind: str


def _safe_binary_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(1, fp + tn))

    roc_auc: float | None = None
    pr_auc: float | None = None
    if len(np.unique(y_true)) == 2:
        roc_auc = round(float(roc_auc_score(y_true, y_prob)), 4)
        pr_auc = round(float(average_precision_score(y_true, y_prob)), 4)

    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "threshold": round(float(threshold), 4),
        "labelled_test_samples": int(len(y_true)),
    }


def _normalize_iforest_scores(
    raw_decision: np.ndarray,
    scale_min: float,
    scale_max: float,
) -> np.ndarray:
    """Invert IsolationForest decision_function (lower=more anomalous) to [0, 1]."""
    inverted = -raw_decision
    denom = max(1e-6, scale_max - scale_min)
    normed = (inverted - scale_min) / denom
    return np.clip(normed, 0.0, 1.0)


def train_isolation_forest(
    *,
    x_train: np.ndarray,
    x_val: np.ndarray,
    x_test: np.ndarray,
    y_test: list[int | None],
    contamination: float = 0.12,
    random_state: int = 42,
) -> SklearnTrainResult:
    """Train reproducible IsolationForest + StandardScaler and evaluate on held-out test set."""
    scaler = StandardScaler()
    x_tr_s = scaler.fit_transform(x_train)
    x_val_s = scaler.transform(x_val) if len(x_val) > 0 else x_tr_s
    x_te_s = scaler.transform(x_test) if len(x_test) > 0 else x_tr_s

    iso = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=random_state,
        n_jobs=1,
    )
    iso.fit(x_tr_s)

    inv_train = -iso.decision_function(x_tr_s)
    scale_min = float(np.percentile(inv_train, 2))
    scale_max = float(np.percentile(inv_train, 99))
    if scale_max <= scale_min:
        scale_max = scale_min + 1.0

    val_scores = _normalize_iforest_scores(iso.decision_function(x_val_s), scale_min, scale_max)
    threshold = float(np.percentile(val_scores, max(50.0, (1.0 - contamination) * 100.0)))

    test_scores = _normalize_iforest_scores(iso.decision_function(x_te_s), scale_min, scale_max)

    labelled_pairs = [
        (int(lbl), float(sc))
        for lbl, sc in zip(y_test, test_scores, strict=False)
        if lbl in (0, 1)
    ]
    if labelled_pairs and len({lbl for lbl, _ in labelled_pairs}) == 2:
        yt = np.asarray([p[0] for p in labelled_pairs], dtype=int)
        yp = np.asarray([p[1] for p in labelled_pairs], dtype=float)
        eval_metrics = _safe_binary_metrics(yt, yp, threshold)
        eval_metrics["evaluation_note"] = (
            "Unsupervised anomaly score evaluated against held-out labelled test telemetry "
            "(scores are NOT calibrated probabilities)."
        )
    else:
        eval_metrics = {
            "precision": None,
            "recall": None,
            "f1": None,
            "roc_auc": None,
            "pr_auc": None,
            "false_positive_rate": None,
            "confusion_matrix": None,
            "threshold": round(threshold, 4),
            "labelled_test_samples": len(labelled_pairs),
            "evaluation_note": (
                "Insufficient held-out dual-class labels in test split; reporting threshold "
                "and distributional anomaly rate only (no predictive accuracy claimed)."
            ),
        }

    eval_metrics.update(
        {
            "test_samples": int(len(x_te_s)),
            "test_mean_anomaly_score": round(float(np.mean(test_scores)), 4),
            "test_flagged_rate": round(float(np.mean(test_scores >= threshold)), 4),
        }
    )

    bundle = {
        "model_family": "isolation_forest",
        "scaler": scaler,
        "model": iso,
        "scale_min": scale_min,
        "scale_max": scale_max,
        "threshold": threshold,
        "train_mean": np.mean(x_tr_s, axis=0),
        "train_std": np.maximum(1e-6, np.std(x_tr_s, axis=0)),
    }
    return SklearnTrainResult(
        metrics=eval_metrics,
        hyperparameters={
            "n_estimators": 150,
            "contamination": contamination,
            "random_state": random_state,
        },
        artifact_bytes=pickle.dumps(bundle),
        scoring_kind="unsupervised_anomaly",
    )


class _PlattCalibratedClassifier:
    """Version-safe Platt sigmoid wrapper over prefit HistGradientBoosting logits."""

    def __init__(
        self, base_clf: HistGradientBoostingClassifier, calibrator: LogisticRegression
    ) -> None:
        self.base_clf = base_clf
        self.calibrator = calibrator

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        logits = self.base_clf.decision_function(x).reshape(-1, 1)
        return self.calibrator.predict_proba(logits)


def train_supervised_classifier(
    *,
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    x_test: np.ndarray,
    y_test: np.ndarray,
    random_state: int = 42,
) -> SklearnTrainResult:
    """Train calibrated HistGradientBoostingClassifier strictly on labelled splits."""
    scaler = StandardScaler()
    x_tr_s = scaler.fit_transform(x_train)
    x_val_s = scaler.transform(x_val)
    x_te_s = scaler.transform(x_test)

    min_samples_leaf = max(2, min(20, len(x_train) // 5))
    base_clf = HistGradientBoostingClassifier(
        max_iter=120,
        max_depth=4,
        learning_rate=0.08,
        min_samples_leaf=min_samples_leaf,
        random_state=random_state,
    )
    base_clf.fit(x_tr_s, y_train)

    if len(np.unique(y_val)) == 2 and len(y_val) >= 6:
        val_logits = base_clf.decision_function(x_val_s).reshape(-1, 1)
        calibrator = LogisticRegression(random_state=random_state)
        calibrator.fit(val_logits, y_val)
        predictor: Any = _PlattCalibratedClassifier(base_clf, calibrator)
    else:
        predictor = base_clf

    # Tune decision threshold on validation F1 across safe grid
    val_probs = predictor.predict_proba(x_val_s)[:, 1]
    best_thr = 0.5
    if len(np.unique(y_val)) == 2:
        best_f1 = -1.0
        for candidate in (0.35, 0.45, 0.50, 0.55, 0.65):
            f1_val = float(f1_score(y_val, (val_probs >= candidate).astype(int), zero_division=0))
            if f1_val > best_f1:
                best_f1 = f1_val
                best_thr = candidate

    test_probs = predictor.predict_proba(x_te_s)[:, 1]
    if len(np.unique(y_test)) == 2:
        metrics = _safe_binary_metrics(y_test, test_probs, best_thr)
        metrics["evaluation_note"] = (
            "Calibrated supervised probability evaluated on strictly chronological held-out test "
            "split."
        )
    else:
        metrics = {
            "precision": None,
            "recall": None,
            "f1": None,
            "roc_auc": None,
            "pr_auc": None,
            "false_positive_rate": None,
            "confusion_matrix": None,
            "threshold": round(best_thr, 4),
            "labelled_test_samples": int(len(y_test)),
            "evaluation_note": (
                "Held-out test split contained only one class; classification metrics omitted "
                "to avoid misleading evaluation."
            ),
        }
    metrics["test_samples"] = int(len(y_test))

    bundle = {
        "model_family": "hist_gradient_boosting",
        "scaler": scaler,
        "predictor": predictor,
        "base_clf": base_clf,
        "threshold": best_thr,
        "train_mean": np.mean(x_tr_s, axis=0),
        "train_std": np.maximum(1e-6, np.std(x_tr_s, axis=0)),
    }
    return SklearnTrainResult(
        metrics=metrics,
        hyperparameters={
            "max_iter": 120,
            "max_depth": 4,
            "learning_rate": 0.08,
            "min_samples_leaf": min_samples_leaf,
            "calibration": "sigmoid_prefit",
            "random_state": random_state,
        },
        artifact_bytes=pickle.dumps(bundle),
        scoring_kind="calibrated_probability",
    )


def score_sklearn_artifact(
    artifact_path: Path,
    features: np.ndarray,
) -> tuple[np.ndarray, np.ndarray, str]:
    """Load persisted sklearn bundle and return (scores, per_feature_contribs, scoring_kind)."""
    with artifact_path.open("rb") as fh:
        bundle = pickle.load(fh)

    scaler: StandardScaler = bundle["scaler"]
    x_s = scaler.transform(features)
    train_mean: np.ndarray = bundle["train_mean"]
    train_std: np.ndarray = bundle["train_std"]
    z_scores = np.abs(x_s - train_mean) / train_std

    if bundle["model_family"] == "isolation_forest":
        iso: IsolationForest = bundle["model"]
        scores = _normalize_iforest_scores(
            iso.decision_function(x_s),
            bundle["scale_min"],
            bundle["scale_max"],
        )
        contribs = z_scores * scores[:, None]
        return scores, contribs, "unsupervised_anomaly"

    predictor = bundle["predictor"]
    probs = predictor.predict_proba(x_s)[:, 1]
    contribs = z_scores * probs[:, None]
    return probs, contribs, "calibrated_probability"

"""CPU-only PyTorch tabular autoencoder for behavioral reconstruction anomaly scoring."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import torch
from sklearn.preprocessing import StandardScaler
from torch import nn

from app.modules.ml_detection.sklearn_models import _safe_binary_metrics


class TabularAutoencoder(nn.Module):
    """Symmetric compact MLP autoencoder for tabular security-event feature vectors."""

    def __init__(self, input_dim: int) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 10),
            nn.ReLU(),
            nn.Linear(10, 5),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(5, 10),
            nn.ReLU(),
            nn.Linear(10, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


@dataclass(slots=True)
class PyTorchTrainResult:
    metrics: dict[str, Any]
    hyperparameters: dict[str, Any]
    checkpoint: dict[str, Any]
    scoring_kind: str = "unsupervised_anomaly"


def _normalize_mse(mse: np.ndarray, scale_p95: float) -> np.ndarray:
    denom = max(1e-5, scale_p95 * 1.35)
    return np.clip(mse / denom, 0.0, 1.0)


def train_pytorch_autoencoder(
    *,
    x_train: np.ndarray,
    x_val: np.ndarray,
    x_test: np.ndarray,
    y_train: list[int | None],
    y_test: list[int | None],
    epochs: int = 35,
    learning_rate: float = 0.01,
    random_state: int = 42,
) -> PyTorchTrainResult:
    """Train CPU-only PyTorch autoencoder on baseline telemetry with MSE reconstruction."""
    torch.manual_seed(random_state)
    np.random.seed(random_state)
    device = torch.device("cpu")

    # Prefer training on benign/unlabelled baseline rows when labels exist in train split
    baseline_indices = [idx for idx, lbl in enumerate(y_train) if lbl != 1]
    x_fit = x_train[baseline_indices] if len(baseline_indices) >= 6 else x_train

    scaler = StandardScaler()
    x_fit_s = np.clip(scaler.fit_transform(x_fit), -8.0, 8.0).astype(np.float32)
    x_val_s = (
        np.clip(scaler.transform(x_val), -8.0, 8.0).astype(np.float32)
        if len(x_val) > 0
        else x_fit_s
    )
    x_te_s = (
        np.clip(scaler.transform(x_test), -8.0, 8.0).astype(np.float32)
        if len(x_test) > 0
        else x_fit_s
    )

    input_dim = x_fit_s.shape[1]
    model = TabularAutoencoder(input_dim).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate, weight_decay=1e-4)
    criterion = nn.MSELoss()

    x_tensor = torch.from_numpy(x_fit_s).to(device)
    model.train()
    final_loss = 0.0
    for _ in range(epochs):
        optimizer.zero_grad()
        recon = model(x_tensor)
        loss = criterion(recon, x_tensor)
        loss.backward()
        optimizer.step()
        final_loss = float(loss.item())

    model.eval()
    with torch.no_grad():
        val_t = torch.from_numpy(x_val_s).to(device)
        val_err = torch.mean((val_t - model(val_t)) ** 2, dim=1).cpu().numpy()

        fit_t = torch.from_numpy(x_fit_s).to(device)
        fit_err = torch.mean((fit_t - model(fit_t)) ** 2, dim=1).cpu().numpy()

        te_t = torch.from_numpy(x_te_s).to(device)
        te_err = torch.mean((te_t - model(te_t)) ** 2, dim=1).cpu().numpy()

    scale_p95 = float(max(np.percentile(fit_err, 95), np.percentile(val_err, 90), 1e-4))
    val_scores = _normalize_mse(val_err, scale_p95)
    threshold = float(min(0.85, max(0.45, np.percentile(val_scores, 88))))
    test_scores = _normalize_mse(te_err, scale_p95)

    labelled_pairs = [
        (int(lbl), float(sc))
        for lbl, sc in zip(y_test, test_scores, strict=False)
        if lbl in (0, 1)
    ]
    if labelled_pairs and len({lbl for lbl, _ in labelled_pairs}) == 2:
        yt = np.asarray([p[0] for p in labelled_pairs], dtype=int)
        yp = np.asarray([p[1] for p in labelled_pairs], dtype=float)
        metrics = _safe_binary_metrics(yt, yp, threshold)
        metrics["evaluation_note"] = (
            "PyTorch CPU Autoencoder reconstruction anomaly score evaluated against held-out "
            "labelled test telemetry (scores are NOT calibrated probabilities)."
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
            "threshold": round(threshold, 4),
            "labelled_test_samples": len(labelled_pairs),
            "evaluation_note": (
                "Insufficient held-out dual-class labels in test split; reporting reconstruction "
                "error threshold telemetry only (no predictive accuracy claimed)."
            ),
        }

    metrics.update(
        {
            "test_samples": int(len(x_te_s)),
            "train_final_mse": round(final_loss, 6),
            "p95_reconstruction_mse": round(scale_p95, 6),
            "test_flagged_rate": round(float(np.mean(test_scores >= threshold)), 4),
        }
    )

    checkpoint = {
        "input_dim": input_dim,
        "state_dict": model.state_dict(),
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(),
        "scale_p95": scale_p95,
        "threshold": threshold,
    }
    return PyTorchTrainResult(
        metrics=metrics,
        hyperparameters={
            "architecture": "14-10-5-10-14",
            "epochs": epochs,
            "learning_rate": learning_rate,
            "device": "cpu",
            "random_state": random_state,
        },
        checkpoint=checkpoint,
    )


def score_pytorch_checkpoint(
    artifact_path: Path,
    features: np.ndarray,
) -> tuple[np.ndarray, np.ndarray, str]:
    """Load persisted CPU PyTorch checkpoint and return (scores, feature_mse, scoring_kind)."""
    ckpt = torch.load(artifact_path, map_location="cpu", weights_only=True)
    mean = np.asarray(ckpt["scaler_mean"], dtype=np.float32)
    scale = np.maximum(1e-6, np.asarray(ckpt["scaler_scale"], dtype=np.float32))
    x_s = np.clip((features.astype(np.float32) - mean) / scale, -8.0, 8.0)

    model = TabularAutoencoder(int(ckpt["input_dim"]))
    model.load_state_dict(ckpt["state_dict"])
    model.eval()

    with torch.no_grad():
        xt = torch.from_numpy(x_s)
        recon = model(xt)
        per_feat_sq = ((xt - recon) ** 2).cpu().numpy()
        mse = np.mean(per_feat_sq, axis=1)

    scores = _normalize_mse(mse, float(ckpt["scale_p95"]))
    return scores, per_feat_sq, "unsupervised_anomaly"

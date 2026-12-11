"""Unit tests for Phase 7 feature engineering, sklearn/PyTorch training, and Celery tasks."""

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np

from app.core.celery_app import celery_app
from app.modules.assets.models import Asset
from app.modules.ml_detection import tasks as ml_tasks  # noqa: F401
from app.modules.ml_detection.features import (
    FEATURE_NAMES,
    extract_event_features,
    summarize_feature_attributions,
)
from app.modules.ml_detection.models import SecurityEvent
from app.modules.ml_detection.pytorch_models import (
    score_pytorch_checkpoint,
    train_pytorch_autoencoder,
)
from app.modules.ml_detection.service import _sanitize_payload
from app.modules.ml_detection.sklearn_models import (
    score_sklearn_artifact,
    train_isolation_forest,
    train_supervised_classifier,
)
from app.modules.vuln_intel.models import VulnerabilityFinding


def _make_events_and_context() -> (
    tuple[list[SecurityEvent], list[Asset], list[VulnerabilityFinding]]
):
    ws_id = uuid.uuid4()
    asset_id = uuid.uuid4()
    asset = Asset(
        id=asset_id,
        workspace_id=ws_id,
        name="auth-gateway",
        asset_type="application",
        criticality="critical",
        environment="production",
    )
    vuln = VulnerabilityFinding(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        asset_id=asset_id,
        fingerprint="unit-fp-1",
        title="Auth Library RCE",
        primary_scanner="trivy",
        scanner_severity="critical",
        primary_cve_id="CVE-2026-0001",
        is_kev=True,
        priority_score=91.0,
        priority_level="critical",
        triage_status="new",
    )

    events: list[SecurityEvent] = []
    base = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    for i in range(40):
        is_attack = i % 4 == 3
        day_idx = i // 4
        ts = (
            datetime(2026, 12, 1, 2, 10, tzinfo=UTC) + timedelta(days=day_idx, minutes=i * 2)
            if is_attack
            else base + timedelta(days=day_idx, minutes=(i % 4) * 15)
        )
        events.append(
            SecurityEvent(
                id=uuid.uuid4(),
                workspace_id=ws_id,
                asset_id=asset_id if is_attack else None,
                event_fingerprint=f"unit-ev-{i}",
                event_source="auth" if is_attack else "api",
                event_type="auth.brute_force" if is_attack else "api.health_check",
                actor_identifier="attacker-ext" if is_attack else f"svc-user-{i % 3}",
                source_ip=f"198.51.100.{i % 4}" if is_attack else "10.0.1.5",
                target_resource="/login" if is_attack else "/status",
                action="login" if is_attack else "get",
                outcome="failure" if is_attack else "success",
                severity_hint="critical" if is_attack else "info",
                is_synthetic=True,
                label=1 if is_attack else 0,
                event_timestamp=ts,
            )
        )
    return events, [asset], [vuln]


def test_feature_extraction_is_chronological_and_tracks_missingness() -> None:
    events, assets, vulns = _make_events_and_context()
    dataset = extract_event_features(list(reversed(events)), assets=assets, vulnerabilities=vulns)

    assert dataset.matrix.shape == (40, len(FEATURE_NAMES))
    assert not np.isnan(dataset.matrix).any()
    # Strictly sorted chronologically regardless of input ordering
    timestamps = [e.event_timestamp for e in dataset.events]
    assert timestamps == sorted(timestamps)
    # Normal events without asset_id track higher missing ratio than fully attributed attack events
    assert any(r > 0.0 for r in dataset.missing_ratios)
    assert any(r == 0.0 for r in dataset.missing_ratios)


def test_sklearn_and_pytorch_reproducible_training_and_scoring(tmp_path: Path) -> None:
    events, assets, vulns = _make_events_and_context()
    dataset = extract_event_features(events, assets=assets, vulnerabilities=vulns)
    x_tr, x_va, x_te = dataset.matrix[:24], dataset.matrix[24:32], dataset.matrix[32:]
    y_tr = [int(v) for v in dataset.labels[:24]]
    y_va = [int(v) for v in dataset.labels[24:32]]
    y_te_opt = dataset.labels[32:]
    y_te = [int(v) for v in y_te_opt]

    iso_1 = train_isolation_forest(
        x_train=x_tr, x_val=x_va, x_test=x_te, y_test=y_te_opt, random_state=42
    )
    iso_2 = train_isolation_forest(
        x_train=x_tr, x_val=x_va, x_test=x_te, y_test=y_te_opt, random_state=42
    )
    assert iso_1.scoring_kind == "unsupervised_anomaly"
    assert iso_1.metrics == iso_2.metrics

    iso_path = tmp_path / "iforest.pkl"
    iso_path.write_bytes(iso_1.artifact_bytes)
    iso_scores, iso_contribs, iso_kind = score_sklearn_artifact(iso_path, x_te)
    assert iso_kind == "unsupervised_anomaly"
    assert iso_scores.shape == (len(x_te),)
    assert np.all((iso_scores >= 0.0) & (iso_scores <= 1.0))

    sup = train_supervised_classifier(
        x_train=x_tr, y_train=y_tr, x_val=x_va, y_val=y_va, x_test=x_te, y_test=y_te
    )
    assert sup.scoring_kind == "calibrated_probability"
    assert sup.metrics["f1"] is not None
    assert sup.metrics["roc_auc"] is not None

    sup_path = tmp_path / "hgbc.pkl"
    sup_path.write_bytes(sup.artifact_bytes)
    sup_scores, _, sup_kind = score_sklearn_artifact(sup_path, x_te)
    assert sup_kind == "calibrated_probability"
    assert np.all((sup_scores >= 0.0) & (sup_scores <= 1.0))

    import torch

    ae = train_pytorch_autoencoder(
        x_train=x_tr,
        x_val=x_va,
        x_test=x_te,
        y_train=dataset.labels[:24],
        y_test=y_te_opt,
        epochs=15,
        random_state=42,
    )
    assert ae.scoring_kind == "unsupervised_anomaly"
    assert ae.hyperparameters["device"] == "cpu"
    assert ae.metrics["train_final_mse"] >= 0.0

    ae_path = tmp_path / "ae.pt"
    torch.save(ae.checkpoint, ae_path)
    ae_scores, ae_contribs, ae_kind = score_pytorch_checkpoint(ae_path, x_te)
    assert ae_kind == "unsupervised_anomaly"
    assert ae_scores.shape == (len(x_te),)
    assert np.all((ae_scores >= 0.0) & (ae_scores <= 1.0))

    top_attr = summarize_feature_attributions(
        feature_vector=x_te[0],
        contributions=iso_contribs[0] + ae_contribs[0],
        top_k=4,
    )
    assert len(top_attr) == 4
    assert all("feature" in item and "contribution" in item for item in top_attr)


def test_payload_sanitization_and_celery_registration() -> None:
    cleaned = _sanitize_payload(
        {"api_key": "secret-123", "nested": {"password": "pw", "safe": "ok"}}
    )
    assert cleaned["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["password"] == "[REDACTED]"
    assert cleaned["nested"]["safe"] == "ok"

    assert "aegisgraph.run_ml_training" in celery_app.tasks
    assert "aegisgraph.run_ml_detection" in celery_app.tasks

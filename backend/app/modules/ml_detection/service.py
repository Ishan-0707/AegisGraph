"""Core services for Phase 7 telemetry ingestion, ML/DL training, and threat detection."""

import csv
import hashlib
import io
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import torch
from fastapi import HTTPException, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.modules.assets.models import Asset
from app.modules.attack_paths.models import AttackPath, AttackPathAnalysisRun, AttackPathStep
from app.modules.audit.models import AuditLog
from app.modules.audit.service import record_audit_event
from app.modules.graph.models import GraphNode
from app.modules.ml_detection.features import (
    CRITICALITY_SCORES,
    FEATURE_NAMES,
    extract_event_features,
    summarize_feature_attributions,
)
from app.modules.ml_detection.models import (
    FEATURE_SCHEMA_VERSION,
    ML_RISK_METHODOLOGY_VERSION,
    DetectionTriageEvent,
    MLModelVersion,
    MLTrainingRun,
    SecurityEvent,
    ThreatDetection,
)
from app.modules.ml_detection.pytorch_models import (
    score_pytorch_checkpoint,
    train_pytorch_autoencoder,
)
from app.modules.ml_detection.schemas import (
    DetectionTriageUpdateRequest,
    MLModelVersionOut,
    MLTrainingRunOut,
    RunDetectionRequest,
    RunDetectionResponse,
    SecurityEventIn,
    SecurityEventListResponse,
    SecurityEventOut,
    TelemetryIngestRequest,
    TelemetryIngestResponse,
    ThreatDetectionDetailOut,
    ThreatDetectionListResponse,
    ThreatDetectionOut,
    TrainModelsRequest,
)
from app.modules.ml_detection.sklearn_models import (
    score_sklearn_artifact,
    train_isolation_forest,
    train_supervised_classifier,
)
from app.modules.vuln_intel.models import VulnerabilityFinding
from app.modules.workspaces.models import WorkspaceMembership

SENSITIVE_KEYS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
)

MAX_CSV_BYTES = 2 * 1024 * 1024
MAX_CSV_ROWS = 500


def _sanitize_payload(value: Any, depth: int = 0) -> Any:
    """Recursively redact sensitive keys from ingested event payloads."""
    if depth > 4:
        return "[truncated]"
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in list(value.items())[:30]:
            k_str = str(k)[:80]
            if any(s in k_str.lower() for s in SENSITIVE_KEYS):
                sanitized[k_str] = "[REDACTED]"
            else:
                sanitized[k_str] = _sanitize_payload(v, depth + 1)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_payload(item, depth + 1) for item in value[:25]]
    if isinstance(value, str):
        return value[:500]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:200]


def _compute_event_fingerprint(workspace_id: uuid.UUID, item: SecurityEventIn, ts: datetime) -> str:
    raw = "|".join(
        [
            str(workspace_id),
            item.event_source,
            item.event_type,
            item.actor_identifier or "-",
            item.source_ip or "-",
            item.target_resource or "-",
            str(item.asset_id or "-"),
            item.action,
            item.outcome,
            ts.astimezone(UTC).isoformat(),
            "syn" if item.is_synthetic else "obs",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:64]


def _resolve_model_artifact_path(artifact_filename: str, *, allow_create: bool = False) -> Path:
    settings = get_settings()
    base_dir = Path(settings.ml_storage_dir).resolve()
    if allow_create:
        base_dir.mkdir(parents=True, exist_ok=True)
    target = (base_dir / artifact_filename).resolve()
    if not target.is_relative_to(base_dir):
        raise ValueError("Invalid model artifact storage path")
    if allow_create:
        target.parent.mkdir(parents=True, exist_ok=True)
    return target


def ingest_telemetry_events(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: TelemetryIngestRequest,
    provenance_source: str = "api_ingest",
    ip_address: str | None = None,
) -> TelemetryIngestResponse:
    """Validate, sanitize, deduplicate, and persist normalized workspace telemetry events."""
    supplied_asset_ids = {ev.asset_id for ev in payload.events if ev.asset_id is not None}
    if supplied_asset_ids:
        valid_ids = set(
            db.scalars(
                select(Asset.id).where(
                    Asset.workspace_id == workspace_id,
                    Asset.id.in_(supplied_asset_ids),
                )
            ).all()
        )
        missing = supplied_asset_ids - valid_ids
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="One or more referenced assets were not found in this workspace.",
            )

    now = datetime.now(UTC)
    existing_fps = set(
        db.scalars(
            select(SecurityEvent.event_fingerprint).where(
                SecurityEvent.workspace_id == workspace_id
            )
        ).all()
    )

    ingested = 0
    deduplicated = 0
    for item in payload.events:
        ts = item.event_timestamp.astimezone(UTC) if item.event_timestamp else now
        fp = _compute_event_fingerprint(workspace_id, item, ts)
        if fp in existing_fps:
            deduplicated += 1
            continue
        existing_fps.add(fp)
        db.add(
            SecurityEvent(
                workspace_id=workspace_id,
                asset_id=item.asset_id,
                uploaded_by=actor_user_id,
                event_fingerprint=fp,
                event_source=item.event_source,
                event_type=item.event_type,
                actor_identifier=item.actor_identifier,
                source_ip=item.source_ip,
                target_resource=item.target_resource,
                action=item.action,
                outcome=item.outcome,
                severity_hint=item.severity_hint,
                is_synthetic=item.is_synthetic,
                label=item.label,
                event_timestamp=ts,
                provenance_json={
                    "source": provenance_source,
                    "actor": actor_email or "system",
                },
                raw_payload_json=_sanitize_payload(item.raw_payload),
            )
        )
        ingested += 1

    db.flush()
    total_events = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.workspace_id == workspace_id)
        )
        or 0
    )
    synthetic_count = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.workspace_id == workspace_id,
                SecurityEvent.is_synthetic.is_(True),
            )
        )
        or 0
    )

    record_audit_event(
        db,
        action="telemetry.events.ingested",
        resource_type="security_event",
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={
            "ingested_count": ingested,
            "deduplicated_count": deduplicated,
            "provenance_source": provenance_source,
        },
        ip_address=ip_address,
        commit=True,
    )
    return TelemetryIngestResponse(
        ingested_count=ingested,
        deduplicated_count=deduplicated,
        total_workspace_events=total_events,
        synthetic_count=synthetic_count,
    )


async def ingest_telemetry_csv(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    file: UploadFile,
    ip_address: str | None = None,
) -> TelemetryIngestResponse:
    """Parse bounded CSV telemetry upload safely without executing untrusted data."""
    try:
        raw = await file.read(MAX_CSV_BYTES + 1)
        if len(raw) > MAX_CSV_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="CSV upload exceeds 2 MB limit.",
            )
        return await run_in_threadpool(
            parse_and_ingest_telemetry_csv_bytes,
            db,
            workspace_id=workspace_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            raw=raw,
            filename=(file.filename or "upload.csv")[:120],
            ip_address=ip_address,
        )
    finally:
        await file.close()


def parse_and_ingest_telemetry_csv_bytes(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    raw: bytes,
    filename: str,
    ip_address: str | None = None,
) -> TelemetryIngestResponse:
    """Synchronous bounded CSV telemetry parser invoked off the async event loop."""
    if len(raw) > MAX_CSV_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="CSV upload exceeds 2 MB limit.",
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Telemetry CSV must be valid UTF-8.",
        ) from exc

    reader = csv.DictReader(io.StringIO(text))
    if (
        not reader.fieldnames
        or "event_type" not in reader.fieldnames
        or "action" not in reader.fieldnames
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV must include at least 'event_type' and 'action' columns.",
        )

    parsed_events: list[SecurityEventIn] = []
    for idx, row in enumerate(reader):
        if idx >= MAX_CSV_ROWS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"CSV exceeds maximum {MAX_CSV_ROWS} events per upload.",
            )
        ts_val: datetime | None = None
        if row.get("event_timestamp"):
            try:
                raw_ts = row["event_timestamp"].strip().replace("Z", "+00:00")
                ts_val = datetime.fromisoformat(raw_ts)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid event_timestamp on CSV row {idx + 1}.",
                ) from exc
        lbl_val: int | None = None
        if row.get("label") not in (None, ""):
            try:
                lbl_val = int(str(row["label"]).strip())
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid label value on CSV row {idx + 1}.",
                ) from exc
        asset_uuid: uuid.UUID | None = None
        if row.get("asset_id"):
            try:
                asset_uuid = uuid.UUID(str(row["asset_id"]).strip())
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid asset_id UUID on CSV row {idx + 1}.",
                ) from exc

        is_syn = str(row.get("is_synthetic", "")).strip().lower() in ("true", "1", "yes")
        parsed_events.append(
            SecurityEventIn(
                event_source=(row.get("event_source") or "other").strip(),  # type: ignore[arg-type]
                event_type=(row.get("event_type") or "").strip(),
                actor_identifier=(row.get("actor_identifier") or "").strip() or None,
                source_ip=(row.get("source_ip") or "").strip() or None,
                target_resource=(row.get("target_resource") or "").strip() or None,
                asset_id=asset_uuid,
                action=(row.get("action") or "").strip(),
                outcome=(row.get("outcome") or "unknown").strip(),  # type: ignore[arg-type]
                severity_hint=(row.get("severity_hint") or "info").strip(),  # type: ignore[arg-type]
                is_synthetic=is_syn,
                label=lbl_val,
                event_timestamp=ts_val,
                raw_payload={"csv_filename": filename[:120]},
            )
        )

    if not parsed_events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Telemetry CSV contains no rows.",
        )

    return ingest_telemetry_events(
        db,
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        payload=TelemetryIngestRequest(events=parsed_events),
        provenance_source="csv_upload",
        ip_address=ip_address,
    )


def sync_audit_logs_to_telemetry(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    limit: int = 250,
    ip_address: str | None = None,
) -> TelemetryIngestResponse:
    """Convert workspace audit records into normalized SecurityEvent rows idempotently."""
    audit_rows = list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.workspace_id == workspace_id)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
        ).all()
    )
    existing_fps = set(
        db.scalars(
            select(SecurityEvent.event_fingerprint).where(
                SecurityEvent.workspace_id == workspace_id
            )
        ).all()
    )

    ingested = 0
    deduplicated = 0
    for log in audit_rows:
        fp = f"audit:{log.id}"
        if fp in existing_fps:
            deduplicated += 1
            continue
        existing_fps.add(fp)
        source = "auth" if log.action.startswith("auth.") else "audit"
        if log.outcome == "success":
            outcome = "success"
        elif log.outcome == "denied":
            outcome = "denied"
        else:
            outcome = "failure"
        sev = "medium" if outcome != "success" else "info"
        db.add(
            SecurityEvent(
                workspace_id=workspace_id,
                asset_id=None,
                uploaded_by=actor_user_id,
                event_fingerprint=fp,
                event_source=source,
                event_type=log.action[:64],
                actor_identifier=log.actor_email,
                source_ip=log.ip_address,
                target_resource=f"{log.resource_type}:{log.resource_id or '-'}",
                action=log.action[:120],
                outcome=outcome,
                severity_hint=sev,
                is_synthetic=False,
                label=None,
                event_timestamp=log.created_at,
                provenance_json={"source": "audit_logs", "audit_log_id": str(log.id)},
                raw_payload_json=_sanitize_payload(log.metadata_json),
            )
        )
        ingested += 1

    db.flush()
    total_events = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.workspace_id == workspace_id)
        )
        or 0
    )
    synthetic_count = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.workspace_id == workspace_id,
                SecurityEvent.is_synthetic.is_(True),
            )
        )
        or 0
    )
    record_audit_event(
        db,
        action="telemetry.audit_logs.synced",
        resource_type="security_event",
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={"ingested_count": ingested, "deduplicated_count": deduplicated},
        ip_address=ip_address,
        commit=True,
    )
    return TelemetryIngestResponse(
        ingested_count=ingested,
        deduplicated_count=deduplicated,
        total_workspace_events=total_events,
        synthetic_count=synthetic_count,
    )


def list_telemetry_events(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    event_source: str | None = None,
    outcome: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> SecurityEventListResponse:
    stmt = select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id)
    count_stmt = select(func.count(SecurityEvent.id)).where(
        SecurityEvent.workspace_id == workspace_id
    )
    if event_source:
        stmt = stmt.where(SecurityEvent.event_source == event_source)
        count_stmt = count_stmt.where(SecurityEvent.event_source == event_source)
    if outcome:
        stmt = stmt.where(SecurityEvent.outcome == outcome)
        count_stmt = count_stmt.where(SecurityEvent.outcome == outcome)

    total = int(db.scalar(count_stmt) or 0)
    rows = list(
        db.scalars(
            stmt.order_by(SecurityEvent.event_timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return SecurityEventListResponse(
        items=[SecurityEventOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


def _chronological_splits(n_total: int) -> tuple[int, int]:
    """Compute strictly chronological 60/20/20 split indices."""
    n_train = max(4, int(n_total * 0.6))
    n_val = max(2, int(n_total * 0.2))
    if n_train + n_val >= n_total:
        n_train = max(3, n_total - 2)
        n_val = 1
    return n_train, n_train + n_val


def execute_training_run(
    db: Session,
    *,
    run: MLTrainingRun,
    contamination: float = 0.12,
    epochs: int = 35,
    raise_on_error: bool = False,
) -> MLTrainingRun:
    """Execute reproducible chronological feature prep, ML/DL training, and evaluation."""
    settings = get_settings()
    started_perf = time.perf_counter()
    run.status = "running"
    run.started_at = datetime.now(UTC)
    db.commit()

    try:
        events = list(
            db.scalars(
                select(SecurityEvent).where(SecurityEvent.workspace_id == run.workspace_id)
            ).all()
        )
        assets = list(db.scalars(select(Asset).where(Asset.workspace_id == run.workspace_id)).all())
        vulns = list(
            db.scalars(
                select(VulnerabilityFinding).where(
                    VulnerabilityFinding.workspace_id == run.workspace_id
                )
            ).all()
        )
        dataset = extract_event_features(events, assets=assets, vulnerabilities=vulns)
        n_total = len(dataset.events)
        labelled_pairs = [(i, lbl) for i, lbl in enumerate(dataset.labels) if lbl is not None]
        is_syn_baseline = (
            sum(1 for e in dataset.events if e.is_synthetic) >= max(1, n_total // 2)
            if n_total > 0
            else False
        )
        avg_missing = round(sum(dataset.missing_ratios) / n_total, 4) if n_total > 0 else 0.0

        run.total_events_count = n_total
        run.labelled_count = len(labelled_pairs)

        if n_total < settings.ml_min_unsupervised_samples:
            run.status = "insufficient_data"
            run.dataset_summary_json = {
                "required_minimum_events": settings.ml_min_unsupervised_samples,
                "available_events": n_total,
                "average_missing_field_ratio": avg_missing,
                "synthetic_events": sum(1 for e in dataset.events if e.is_synthetic),
            }
            run.error_message = (
                f"Insufficient telemetry ({n_total} events) for training; minimum "
                f"{settings.ml_min_unsupervised_samples} chronological events required."
            )
            run.completed_at = datetime.now(UTC)
            run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
            db.commit()
            db.refresh(run)
            return run

        val_start, test_start = _chronological_splits(n_total)
        x_tr = dataset.matrix[:val_start]
        x_va = dataset.matrix[val_start:test_start]
        x_te = dataset.matrix[test_start:]
        y_tr = dataset.labels[:val_start]
        y_te = dataset.labels[test_start:]

        run.train_count = len(x_tr)
        run.val_count = len(x_va)
        run.test_count = len(x_te)

        requested_families = (
            ["isolation_forest", "pytorch_autoencoder", "hist_gradient_boosting"]
            if run.model_family == "all"
            else [run.model_family]
        )
        trained_families: list[str] = []
        skipped_notes: dict[str, str] = {}
        ts_tag = datetime.now(UTC).strftime("%Y%m%d%H%M%S")

        def _deactivate_prior(family: str) -> None:
            prior = db.scalars(
                select(MLModelVersion).where(
                    MLModelVersion.workspace_id == run.workspace_id,
                    MLModelVersion.model_family == family,
                    MLModelVersion.is_active.is_(True),
                )
            ).all()
            for row in prior:
                row.is_active = False

        if "isolation_forest" in requested_families:
            iso_res = train_isolation_forest(
                x_train=x_tr,
                x_val=x_va,
                x_test=x_te,
                y_test=y_te,
                contamination=contamination,
            )
            rel_name = f"{run.workspace_id}/{uuid.uuid4().hex}_iforest.pkl"
            out_path = _resolve_model_artifact_path(rel_name, allow_create=True)
            out_path.write_bytes(iso_res.artifact_bytes)
            _deactivate_prior("isolation_forest")
            db.add(
                MLModelVersion(
                    workspace_id=run.workspace_id,
                    training_run_id=run.id,
                    model_name="AegisGraph Isolation Forest Anomaly Detector",
                    model_family="isolation_forest",
                    version_tag=f"if-{ts_tag}",
                    framework="scikit-learn",
                    scoring_kind=iso_res.scoring_kind,
                    feature_schema_version=FEATURE_SCHEMA_VERSION,
                    is_active=True,
                    is_synthetic_baseline=is_syn_baseline,
                    hyperparameters_json=iso_res.hyperparameters,
                    metrics_json=iso_res.metrics,
                    artifact_filename=rel_name,
                    training_samples_count=len(x_tr),
                )
            )
            trained_families.append("isolation_forest")

        if "pytorch_autoencoder" in requested_families:
            ae_res = train_pytorch_autoencoder(
                x_train=x_tr,
                x_val=x_va,
                x_test=x_te,
                y_train=y_tr,
                y_test=y_te,
                epochs=epochs,
            )
            rel_name = f"{run.workspace_id}/{uuid.uuid4().hex}_autoencoder.pt"
            out_path = _resolve_model_artifact_path(rel_name, allow_create=True)
            torch.save(ae_res.checkpoint, out_path)
            _deactivate_prior("pytorch_autoencoder")
            db.add(
                MLModelVersion(
                    workspace_id=run.workspace_id,
                    training_run_id=run.id,
                    model_name="AegisGraph PyTorch Behavioral Autoencoder (CPU)",
                    model_family="pytorch_autoencoder",
                    version_tag=f"ae-{ts_tag}",
                    framework="pytorch",
                    scoring_kind=ae_res.scoring_kind,
                    feature_schema_version=FEATURE_SCHEMA_VERSION,
                    is_active=True,
                    is_synthetic_baseline=is_syn_baseline,
                    hyperparameters_json=ae_res.hyperparameters,
                    metrics_json=ae_res.metrics,
                    artifact_filename=rel_name,
                    training_samples_count=len(x_tr),
                )
            )
            trained_families.append("pytorch_autoencoder")

        if "hist_gradient_boosting" in requested_families:
            # Strict supervised gate: sufficient labelled rows & dual classes in train+val
            lbl_indices = [i for i, lbl in enumerate(dataset.labels) if lbl is not None]
            if len(lbl_indices) >= settings.ml_min_supervised_samples:
                x_lbl = dataset.matrix[lbl_indices]
                y_lbl = np.asarray([dataset.labels[i] for i in lbl_indices], dtype=int)
                l_val_s, l_test_s = _chronological_splits(len(lbl_indices))
                y_l_tr = y_lbl[:l_val_s]
                y_l_va = y_lbl[l_val_s:l_test_s]
                y_l_te = y_lbl[l_test_s:]
                if (
                    len(np.unique(y_l_tr)) == 2
                    and int(np.sum(y_l_tr == 1)) >= 2
                    and int(np.sum(y_l_tr == 0)) >= 2
                ):
                    sup_res = train_supervised_classifier(
                        x_train=x_lbl[:l_val_s],
                        y_train=y_l_tr,
                        x_val=x_lbl[l_val_s:l_test_s],
                        y_val=y_l_va,
                        x_test=x_lbl[l_test_s:],
                        y_test=y_l_te,
                    )
                    rel_name = f"{run.workspace_id}/{uuid.uuid4().hex}_hgbc.pkl"
                    out_path = _resolve_model_artifact_path(rel_name, allow_create=True)
                    out_path.write_bytes(sup_res.artifact_bytes)
                    _deactivate_prior("hist_gradient_boosting")
                    db.add(
                        MLModelVersion(
                            workspace_id=run.workspace_id,
                            training_run_id=run.id,
                            model_name="AegisGraph Calibrated Threat Classifier",
                            model_family="hist_gradient_boosting",
                            version_tag=f"hgbc-{ts_tag}",
                            framework="scikit-learn",
                            scoring_kind=sup_res.scoring_kind,
                            feature_schema_version=FEATURE_SCHEMA_VERSION,
                            is_active=True,
                            is_synthetic_baseline=is_syn_baseline,
                            hyperparameters_json=sup_res.hyperparameters,
                            metrics_json=sup_res.metrics,
                            artifact_filename=rel_name,
                            training_samples_count=len(y_l_tr),
                        )
                    )
                    trained_families.append("hist_gradient_boosting")
                else:
                    skipped_notes["hist_gradient_boosting"] = (
                        "Labelled training split lacked >=2 positive and >=2 negative samples."
                    )
            else:
                skipped_notes["hist_gradient_boosting"] = (
                    f"Requires >= {settings.ml_min_supervised_samples} labelled events with both "
                    f"benign and malicious classes (found {len(lbl_indices)})."
                )

        if not trained_families:
            run.status = "insufficient_data"
            run.error_message = next(iter(skipped_notes.values()), "No eligible models trained.")
        else:
            run.status = "completed"

        run.dataset_summary_json = {
            "average_missing_field_ratio": avg_missing,
            "synthetic_events": sum(1 for e in dataset.events if e.is_synthetic),
            "trained_families": trained_families,
            "skipped_families": skipped_notes,
            "feature_names": list(FEATURE_NAMES),
        }
        run.completed_at = datetime.now(UTC)
        run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        db.commit()
        db.refresh(run)
        return run
    except Exception as exc:  # noqa: BLE001
        if raise_on_error:
            raise
        db.rollback()
        run.status = "failed"
        run.error_message = str(exc)[:1000]
        run.completed_at = datetime.now(UTC)
        run.duration_ms = round((time.perf_counter() - started_perf) * 1000)
        db.add(run)
        db.commit()
        db.refresh(run)
        return run


def trigger_ml_training(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    request: TrainModelsRequest,
    ip_address: str | None = None,
) -> MLTrainingRunOut:
    """Create training run record and execute inline or via Celery worker."""
    run = MLTrainingRun(
        workspace_id=workspace_id,
        triggered_by=actor_user_id,
        model_family=request.model_family,
        status="queued",
    )
    db.add(run)
    db.flush()

    if request.run_async:
        from app.modules.ml_detection.tasks import run_ml_training_task

        try:
            task = run_ml_training_task.delay(
                str(run.id),
                str(workspace_id),
                request.contamination,
                request.epochs,
            )
            run.celery_task_id = task.id
            db.commit()
            db.refresh(run)
        except Exception as exc:  # noqa: BLE001
            run.status = "failed"
            run.error_message = f"Failed to enqueue ML training task: {type(exc).__name__}"
            run.completed_at = datetime.now(UTC)
            record_audit_event(
                db,
                action="ml.training.dispatch_failed",
                resource_type="ml_training_run",
                resource_id=str(run.id),
                outcome="failure",
                workspace_id=workspace_id,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                metadata={"error_type": type(exc).__name__},
                ip_address=ip_address,
            )
            db.commit()
            raise AppError(
                "Unable to enqueue ML training task to background worker.",
                code="ml_training_dispatch_failed",
                status_code=503,
            ) from exc
    else:
        run = execute_training_run(
            db,
            run=run,
            contamination=request.contamination,
            epochs=request.epochs,
        )

    record_audit_event(
        db,
        action="ml.training.triggered",
        resource_type="ml_training_run",
        resource_id=str(run.id),
        outcome="success" if run.status != "failed" else "failure",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={
            "model_family": request.model_family,
            "run_async": request.run_async,
            "status": run.status,
        },
        ip_address=ip_address,
        commit=True,
    )
    return MLTrainingRunOut.model_validate(run)


def list_ml_models(db: Session, *, workspace_id: uuid.UUID) -> list[MLModelVersionOut]:
    rows = list(
        db.scalars(
            select(MLModelVersion)
            .where(MLModelVersion.workspace_id == workspace_id)
            .order_by(MLModelVersion.trained_at.desc())
        ).all()
    )
    return [MLModelVersionOut.model_validate(r) for r in rows]


def list_training_runs(db: Session, *, workspace_id: uuid.UUID) -> list[MLTrainingRunOut]:
    rows = list(
        db.scalars(
            select(MLTrainingRun)
            .where(MLTrainingRun.workspace_id == workspace_id)
            .order_by(MLTrainingRun.created_at.desc())
            .limit(25)
        ).all()
    )
    return [MLTrainingRunOut.model_validate(r) for r in rows]


def _severity_from_risk(risk_score: float) -> str:
    if risk_score >= 82.0:
        return "critical"
    if risk_score >= 64.0:
        return "high"
    if risk_score >= 42.0:
        return "medium"
    if risk_score >= 22.0:
        return "low"
    return "info"


def execute_threat_detection(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    request: RunDetectionRequest,
) -> RunDetectionResponse:
    """Score recent workspace events via active ML/DL models and correlate evidence."""
    active_models = list(
        db.scalars(
            select(MLModelVersion)
            .where(
                MLModelVersion.workspace_id == workspace_id,
                MLModelVersion.is_active.is_(True),
            )
            .order_by(MLModelVersion.trained_at.desc())
        ).all()
    )
    if not active_models:
        return RunDetectionResponse(
            events_scored=0,
            detections_created=0,
            detections_updated=0,
            models_used=[],
            insufficient_data=True,
            notice="No active ML/DL models exist in this workspace. Train models first.",
        )

    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.workspace_id == workspace_id)
            .order_by(SecurityEvent.event_timestamp.asc())
        ).all()
    )
    if len(events) < 5:
        return RunDetectionResponse(
            events_scored=len(events),
            detections_created=0,
            detections_updated=0,
            models_used=[],
            insufficient_data=True,
            notice=(
                f"Insufficient telemetry ({len(events)}/5 minimum events) for anomaly inference."
            ),
        )

    assets = list(db.scalars(select(Asset).where(Asset.workspace_id == workspace_id)).all())
    vulns = list(
        db.scalars(
            select(VulnerabilityFinding).where(VulnerabilityFinding.workspace_id == workspace_id)
        ).all()
    )
    dataset = extract_event_features(events, assets=assets, vulnerabilities=vulns)

    start_idx = max(0, len(dataset.events) - request.max_events)
    target_events = dataset.events[start_idx:]
    target_matrix = dataset.matrix[start_idx:]

    # Build evidence-backed lookup maps (asset -> open vulns, asset -> active attack path)
    assets_by_id = {a.id: a for a in assets}
    vulns_by_asset: dict[uuid.UUID, list[VulnerabilityFinding]] = {}
    for v in vulns:
        if v.asset_id and v.triage_status not in ("resolved", "false_positive"):
            vulns_by_asset.setdefault(v.asset_id, []).append(v)
    for v_list in vulns_by_asset.values():
        v_list.sort(key=lambda x: float(x.priority_score or 0.0), reverse=True)

    attack_path_by_asset: dict[uuid.UUID, uuid.UUID] = {}
    latest_ap_run = db.scalar(
        select(AttackPathAnalysisRun)
        .where(
            AttackPathAnalysisRun.workspace_id == workspace_id,
            AttackPathAnalysisRun.status == "completed",
        )
        .order_by(AttackPathAnalysisRun.completed_at.desc())
    )
    if latest_ap_run is not None:
        asset_nodes = {
            gn.id: uuid.UUID(gn.node_key.split("asset:", 1)[1])
            for gn in db.scalars(
                select(GraphNode).where(
                    GraphNode.workspace_id == workspace_id,
                    GraphNode.entity_type == "asset",
                    GraphNode.is_active.is_(True),
                )
            ).all()
            if gn.node_key.startswith("asset:")
        }
        paths = list(
            db.scalars(
                select(AttackPath)
                .where(AttackPath.analysis_run_id == latest_ap_run.id)
                .order_by(AttackPath.overall_risk_score.desc())
            ).all()
        )
        path_steps = list(
            db.scalars(
                select(AttackPathStep).where(
                    AttackPathStep.workspace_id == workspace_id,
                    AttackPathStep.attack_path_id.in_([p.id for p in paths]),
                )
            ).all()
        )
        nodes_in_path: dict[uuid.UUID, set[uuid.UUID]] = {}
        for st in path_steps:
            s = nodes_in_path.setdefault(st.attack_path_id, set())
            s.add(st.source_node_id)
            s.add(st.target_node_id)
        for p in paths:
            for gn_id in nodes_in_path.get(p.id, set()):
                aid = asset_nodes.get(gn_id)
                if aid and aid not in attack_path_by_asset:
                    attack_path_by_asset[aid] = p.id

    # Score target slice across every active model safely
    model_outputs: list[tuple[MLModelVersion, np.ndarray, np.ndarray, str]] = []
    for model in active_models:
        artifact_path = _resolve_model_artifact_path(model.artifact_filename, allow_create=False)
        if not artifact_path.is_file():
            continue
        if model.framework == "scikit-learn":
            scores, contribs, s_kind = score_sklearn_artifact(artifact_path, target_matrix)
        else:
            scores, contribs, s_kind = score_pytorch_checkpoint(artifact_path, target_matrix)
        model_outputs.append((model, scores, contribs, s_kind))

    if not model_outputs:
        return RunDetectionResponse(
            events_scored=0,
            detections_created=0,
            detections_updated=0,
            models_used=[],
            insufficient_data=True,
            notice="Active model metadata exists but serialized model artifacts were not found.",
        )

    existing_by_fp = {
        d.fingerprint: d
        for d in db.scalars(
            select(ThreatDetection).where(ThreatDetection.workspace_id == workspace_id)
        ).all()
    }

    created = 0
    updated = 0
    for row_idx, ev in enumerate(target_events):
        flagged: list[tuple[MLModelVersion, float, np.ndarray, str]] = []
        for model, scores, contribs, s_kind in model_outputs:
            score_val = float(scores[row_idx])
            thr = (
                request.probability_threshold
                if s_kind == "calibrated_probability"
                else request.anomaly_threshold
            )
            if score_val >= thr:
                flagged.append((model, score_val, contribs[row_idx], s_kind))

        if not flagged:
            continue

        # Prefer calibrated supervised classifier if flagged; else highest anomaly scorer
        flagged.sort(
            key=lambda tup: (1 if tup[3] == "calibrated_probability" else 0, tup[1]),
            reverse=True,
        )
        lead_model, lead_score, lead_contrib, lead_kind = flagged[0]
        max_anomaly_score = max(
            (
                float(scores[row_idx])
                for _, scores, _, scoring_kind in model_outputs
                if scoring_kind == "unsupervised_anomaly"
            ),
            default=0.0,
        )

        asset_obj = assets_by_id.get(ev.asset_id) if ev.asset_id else None
        crit_val = CRITICALITY_SCORES.get(asset_obj.criticality, 0.25) if asset_obj else 0.25
        asset_vulns = vulns_by_asset.get(ev.asset_id, []) if ev.asset_id else []
        top_vuln = asset_vulns[0] if asset_vulns else None
        has_kev = any(v.is_kev for v in asset_vulns)
        correlated_cves = [v.primary_cve_id for v in asset_vulns[:5] if v.primary_cve_id]
        linked_ap_id = attack_path_by_asset.get(ev.asset_id) if ev.asset_id else None

        vuln_bonus = (
            15.0
            if has_kev
            else (8.0 if top_vuln and (top_vuln.priority_score or 0) >= 60 else 0.0)
        )
        consensus_bonus = (
            10.0 if (len(flagged) >= 2 or float(target_matrix[row_idx][0]) >= 0.5) else 0.0
        )
        aegis_risk = min(
            100.0,
            round(lead_score * 55.0 + crit_val * 20.0 + vuln_bonus + consensus_bonus, 2),
        )
        severity = _severity_from_risk(aegis_risk)
        cal_prob = round(lead_score, 4) if lead_kind == "calibrated_probability" else None
        confidence = round(min(0.99, 0.45 + 0.15 * len(flagged) + 0.30 * lead_score), 4)

        attributions = summarize_feature_attributions(
            feature_vector=target_matrix[row_idx],
            contributions=lead_contrib,
            top_k=5,
        )

        fp_src = "|".join(
            [
                str(workspace_id),
                ev.event_type,
                ev.actor_identifier or "-",
                str(ev.asset_id or "-"),
                ev.target_resource or "-",
                lead_model.model_family,
            ]
        )
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:64]

        target_label = asset_obj.name if asset_obj else (ev.target_resource or "workspace scope")
        actor_label = ev.actor_identifier or "unattributed actor"
        title = (
            f"Anomalous {ev.event_type} behavior by {actor_label} on {target_label}"
        )[:295]
        desc = (
            f"Detected via {lead_model.model_name} ({lead_kind.replace('_', ' ')}). "
            f"Score={lead_score:.3f}, AegisGraph derived risk={aegis_risk:.1f}/100 "
            f"({ML_RISK_METHODOLOGY_VERSION}). Signal is a statistical/ML indicator, not an "
            f"official CVSS/EPSS score or independently verified compromise."
        )
        evidence = {
            "trigger_event_id": str(ev.id),
            "event_source": ev.event_source,
            "event_type": ev.event_type,
            "actor_identifier": ev.actor_identifier,
            "source_ip": ev.source_ip,
            "target_resource": ev.target_resource,
            "outcome": ev.outcome,
            "event_timestamp": ev.event_timestamp.isoformat(),
            "models_flagged": [
                {
                    "model_family": m.model_family,
                    "version_tag": m.version_tag,
                    "scoring_kind": sk,
                    "score": round(float(sc), 4),
                }
                for m, sc, _, sk in flagged
            ],
            "risk_methodology": ML_RISK_METHODOLOGY_VERSION,
            "note": (
                "Correlations to asset, vulnerabilities, and attack paths are included only "
                "where supported by observed event asset_id linkage."
            ),
        }

        existing = existing_by_fp.get(fp)
        if existing is not None:
            existing.occurrence_count += 1
            existing.last_detected_at = max(existing.last_detected_at, ev.event_timestamp)
            existing.model_version_id = lead_model.id
            existing.anomaly_score = round(max_anomaly_score, 4)
            existing.calibrated_probability = cal_prob
            existing.aegis_risk_score = aegis_risk
            existing.severity = severity
            existing.confidence = confidence
            existing.vulnerability_id = top_vuln.id if top_vuln else existing.vulnerability_id
            existing.attack_path_id = linked_ap_id or existing.attack_path_id
            existing.correlated_cves_json = correlated_cves
            existing.feature_attributions_json = attributions
            existing.evidence_json = evidence
            existing.is_synthetic_demo = existing.is_synthetic_demo or ev.is_synthetic
            updated += 1
        else:
            det = ThreatDetection(
                workspace_id=workspace_id,
                fingerprint=fp,
                model_version_id=lead_model.id,
                asset_id=ev.asset_id,
                vulnerability_id=top_vuln.id if top_vuln else None,
                attack_path_id=linked_ap_id,
                title=title,
                description=desc,
                detection_source=lead_model.model_family,
                signal_kind=lead_kind,
                severity=severity,
                anomaly_score=round(max_anomaly_score, 4),
                calibrated_probability=cal_prob,
                aegis_risk_score=aegis_risk,
                confidence=confidence,
                triage_status="new",
                feature_attributions_json=attributions,
                evidence_json=evidence,
                correlated_cves_json=correlated_cves,
                is_synthetic_demo=ev.is_synthetic,
                occurrence_count=1,
                first_detected_at=ev.event_timestamp,
                last_detected_at=ev.event_timestamp,
            )
            db.add(det)
            existing_by_fp[fp] = det
            created += 1

    db.commit()
    return RunDetectionResponse(
        events_scored=len(target_events),
        detections_created=created,
        detections_updated=updated,
        models_used=[m.model_family for m, _, _, _ in model_outputs],
        insufficient_data=False,
    )


def trigger_threat_detection(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    request: RunDetectionRequest,
    ip_address: str | None = None,
) -> RunDetectionResponse:
    if request.run_async:
        from app.modules.ml_detection.tasks import run_ml_detection_task

        try:
            run_ml_detection_task.delay(
                str(workspace_id),
                request.max_events,
                request.anomaly_threshold,
                request.probability_threshold,
            )
        except Exception as exc:  # noqa: BLE001
            record_audit_event(
                db,
                action="ml.detection.dispatch_failed",
                resource_type="threat_detection",
                outcome="failure",
                workspace_id=workspace_id,
                actor_user_id=actor_user_id,
                actor_email=actor_email,
                metadata={"error_type": type(exc).__name__},
                ip_address=ip_address,
                commit=True,
            )
            raise AppError(
                "Unable to enqueue threat detection task to background worker.",
                code="ml_detection_dispatch_failed",
                status_code=503,
            ) from exc
        res = RunDetectionResponse(
            events_scored=0,
            detections_created=0,
            detections_updated=0,
            models_used=[],
            insufficient_data=False,
            notice="Detection sweep queued on Celery worker.",
        )
    else:
        res = execute_threat_detection(db, workspace_id=workspace_id, request=request)

    record_audit_event(
        db,
        action="ml.detection.executed",
        resource_type="threat_detection",
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={
            "events_scored": res.events_scored,
            "detections_created": res.detections_created,
            "detections_updated": res.detections_updated,
            "run_async": request.run_async,
        },
        ip_address=ip_address,
        commit=True,
    )
    return res


def list_detections(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    severity: str | None = None,
    triage_status: str | None = None,
    detection_source: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> ThreatDetectionListResponse:
    stmt = select(ThreatDetection).where(ThreatDetection.workspace_id == workspace_id)
    count_stmt = select(func.count(ThreatDetection.id)).where(
        ThreatDetection.workspace_id == workspace_id
    )
    if severity:
        stmt = stmt.where(ThreatDetection.severity == severity)
        count_stmt = count_stmt.where(ThreatDetection.severity == severity)
    if triage_status:
        stmt = stmt.where(ThreatDetection.triage_status == triage_status)
        count_stmt = count_stmt.where(ThreatDetection.triage_status == triage_status)
    if detection_source:
        stmt = stmt.where(ThreatDetection.detection_source == detection_source)
        count_stmt = count_stmt.where(ThreatDetection.detection_source == detection_source)
    if search:
        term = f"%{search.strip()}%"
        stmt = stmt.where(ThreatDetection.title.ilike(term))
        count_stmt = count_stmt.where(ThreatDetection.title.ilike(term))

    total = int(db.scalar(count_stmt) or 0)
    rows = list(
        db.scalars(
            stmt.order_by(
                ThreatDetection.aegis_risk_score.desc(),
                ThreatDetection.last_detected_at.desc(),
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return ThreatDetectionListResponse(
        items=[ThreatDetectionOut.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


def get_detection_detail(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    detection_id: uuid.UUID,
) -> ThreatDetectionDetailOut:
    det = db.scalar(
        select(ThreatDetection).where(
            ThreatDetection.workspace_id == workspace_id,
            ThreatDetection.id == detection_id,
        )
    )
    if det is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat detection not found in workspace.",
        )
    history = list(
        db.scalars(
            select(DetectionTriageEvent)
            .where(
                DetectionTriageEvent.workspace_id == workspace_id,
                DetectionTriageEvent.detection_id == det.id,
            )
            .order_by(DetectionTriageEvent.created_at.desc())
        ).all()
    )
    base = ThreatDetectionOut.model_validate(det).model_dump()
    base["triage_history"] = history
    return ThreatDetectionDetailOut.model_validate(base)


def update_detection_triage(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    detection_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_email: str | None,
    payload: DetectionTriageUpdateRequest,
    ip_address: str | None = None,
) -> ThreatDetectionDetailOut:
    det = db.scalar(
        select(ThreatDetection).where(
            ThreatDetection.workspace_id == workspace_id,
            ThreatDetection.id == detection_id,
        )
    )
    if det is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat detection not found in workspace.",
        )

    if payload.assigned_to_user_id is not None:
        member = db.scalar(
            select(WorkspaceMembership).where(
                WorkspaceMembership.workspace_id == workspace_id,
                WorkspaceMembership.user_id == payload.assigned_to_user_id,
            )
        )
        if member is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Assigned user must be a member of this workspace.",
            )
        det.assigned_to_user_id = payload.assigned_to_user_id

    prev_status = det.triage_status
    det.triage_status = payload.triage_status
    if payload.note is not None:
        det.investigation_notes = payload.note.strip() or None

    db.add(
        DetectionTriageEvent(
            workspace_id=workspace_id,
            detection_id=det.id,
            actor_user_id=actor_user_id,
            from_status=prev_status,
            to_status=payload.triage_status,
            note=payload.note.strip() if payload.note else None,
        )
    )
    db.flush()

    record_audit_event(
        db,
        action="ml.detection.triaged",
        resource_type="threat_detection",
        resource_id=str(det.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        metadata={"from_status": prev_status, "to_status": payload.triage_status},
        ip_address=ip_address,
        commit=True,
    )
    return get_detection_detail(db, workspace_id=workspace_id, detection_id=det.id)

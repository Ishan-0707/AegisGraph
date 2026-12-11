"""SQLAlchemy models for telemetry, ML/DL models, and threat detections."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

FEATURE_SCHEMA_VERSION = "ml-feat-v1.0"
ML_RISK_METHODOLOGY_VERSION = "ml-risk-v1.0"

EVENT_SOURCES = (
    "auth",
    "api",
    "network",
    "process",
    "container",
    "audit",
    "synthetic_demo",
    "other",
)
EVENT_OUTCOMES = ("success", "failure", "denied", "blocked", "unknown")
SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")
TRAINING_STATUSES = ("queued", "running", "completed", "insufficient_data", "failed")
MODEL_FAMILIES = ("isolation_forest", "hist_gradient_boosting", "pytorch_autoencoder")
MODEL_FRAMEWORKS = ("scikit-learn", "pytorch")
SCORING_KINDS = ("unsupervised_anomaly", "calibrated_probability")
DETECTION_TRIAGE_STATUSES = (
    "new",
    "acknowledged",
    "investigating",
    "resolved",
    "false_positive",
)


class SecurityEvent(Base):
    """Normalized workspace-scoped telemetry event used for analytics & ML features."""

    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("workspace_id", "event_fingerprint", name="uq_security_events_ws_fp"),
        CheckConstraint(
            "event_source IN ('auth', 'api', 'network', 'process', 'container', "
            "'audit', 'synthetic_demo', 'other')",
            name="ck_security_events_source",
        ),
        CheckConstraint(
            "outcome IN ('success', 'failure', 'denied', 'blocked', 'unknown')",
            name="ck_security_events_outcome",
        ),
        CheckConstraint(
            "severity_hint IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_security_events_severity",
        ),
        CheckConstraint("label IS NULL OR label IN (0, 1)", name="ck_security_events_label"),
        Index("ix_security_events_ws_ts", "workspace_id", "event_timestamp"),
        Index("ix_security_events_ws_actor", "workspace_id", "actor_identifier"),
        Index("ix_security_events_ws_asset", "workspace_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
    )
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    event_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    event_source: Mapped[str] = mapped_column(String(32), nullable=False, default="other")
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_identifier: Mapped[str | None] = mapped_column(String(200), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_resource: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False, default="unknown")
    severity_hint: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    label: Mapped[int | None] = mapped_column(Integer, nullable=True)
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    provenance_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    raw_payload_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class MLTrainingRun(Base):
    """Execution telemetry and split stats for ML/DL model training runs."""

    __tablename__ = "ml_training_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'insufficient_data', 'failed')",
            name="ck_ml_training_runs_status",
        ),
        Index("ix_ml_training_runs_ws_created", "workspace_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    celery_task_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_family: Mapped[str] = mapped_column(String(48), nullable=False, default="all")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    total_events_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    train_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    val_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    test_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    labelled_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dataset_summary_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class MLModelVersion(Base):
    """Persisted scikit-learn / PyTorch model version with held-out evaluation metrics."""

    __tablename__ = "ml_model_versions"
    __table_args__ = (
        CheckConstraint(
            "model_family IN ('isolation_forest', 'hist_gradient_boosting', "
            "'pytorch_autoencoder')",
            name="ck_ml_models_family",
        ),
        CheckConstraint(
            "framework IN ('scikit-learn', 'pytorch')",
            name="ck_ml_models_framework",
        ),
        CheckConstraint(
            "scoring_kind IN ('unsupervised_anomaly', 'calibrated_probability')",
            name="ck_ml_models_scoring_kind",
        ),
        Index("ix_ml_models_ws_family_active", "workspace_id", "model_family", "is_active"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    training_run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("ml_training_runs.id", ondelete="SET NULL"),
        nullable=True,
    )
    model_name: Mapped[str] = mapped_column(String(120), nullable=False)
    model_family: Mapped[str] = mapped_column(String(48), nullable=False)
    version_tag: Mapped[str] = mapped_column(String(64), nullable=False)
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    scoring_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default=FEATURE_SCHEMA_VERSION
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_synthetic_baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    hyperparameters_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    metrics_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    # Internal storage filename (never exposed in API schemas)
    artifact_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    training_samples_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    trained_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ThreatDetection(Base):
    """Deduplicated ML/DL or behavioral detection integrated with workspace security context."""

    __tablename__ = "threat_detections"
    __table_args__ = (
        UniqueConstraint("workspace_id", "fingerprint", name="uq_threat_detections_ws_fp"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_threat_detections_severity",
        ),
        CheckConstraint(
            "triage_status IN ('new', 'acknowledged', 'investigating', 'resolved', "
            "'false_positive')",
            name="ck_threat_detections_triage_status",
        ),
        CheckConstraint(
            "signal_kind IN ('unsupervised_anomaly', 'calibrated_probability', "
            "'behavioral_threshold')",
            name="ck_threat_detections_signal_kind",
        ),
        CheckConstraint(
            "anomaly_score >= 0.0 AND anomaly_score <= 1.0",
            name="ck_threat_detections_anomaly_range",
        ),
        CheckConstraint(
            "calibrated_probability IS NULL OR "
            "(calibrated_probability >= 0.0 AND calibrated_probability <= 1.0)",
            name="ck_threat_detections_prob_range",
        ),
        CheckConstraint(
            "aegis_risk_score >= 0.0 AND aegis_risk_score <= 100.0",
            name="ck_threat_detections_risk_range",
        ),
        Index("ix_threat_detections_ws_sev_triage", "workspace_id", "severity", "triage_status"),
        Index("ix_threat_detections_ws_asset", "workspace_id", "asset_id"),
        Index("ix_threat_detections_ws_last", "workspace_id", "last_detected_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("ml_model_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
    )
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerability_findings.id", ondelete="SET NULL"),
        nullable=True,
    )
    attack_path_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("attack_paths.id", ondelete="SET NULL"),
        nullable=True,
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    detection_source: Mapped[str] = mapped_column(String(48), nullable=False)
    signal_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    calibrated_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    aegis_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    triage_status: Mapped[str] = mapped_column(String(24), nullable=False, default="new")
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    investigation_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    feature_attributions_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    evidence_json: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    correlated_cves_json: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    is_synthetic_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class DetectionTriageEvent(Base):
    """Immutable lifecycle audit event for threat detection triage."""

    __tablename__ = "detection_triage_events"
    __table_args__ = (
        Index("ix_detection_triage_ws_det", "workspace_id", "detection_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    detection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("threat_detections.id", ondelete="CASCADE"),
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    from_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

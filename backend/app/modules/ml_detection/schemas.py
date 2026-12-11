"""Pydantic v2 schemas for Phase 7 Telemetry, ML/DL Models, Behavioral Analytics & Detections."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EventSource = Literal[
    "auth",
    "api",
    "network",
    "process",
    "container",
    "audit",
    "synthetic_demo",
    "other",
]
EventOutcome = Literal["success", "failure", "denied", "blocked", "unknown"]
SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
ModelFamily = Literal[
    "isolation_forest",
    "hist_gradient_boosting",
    "pytorch_autoencoder",
    "all",
]
DetectionTriageStatus = Literal[
    "new",
    "acknowledged",
    "investigating",
    "resolved",
    "false_positive",
]


class SecurityEventIn(BaseModel):
    event_source: EventSource = "other"
    event_type: str = Field(min_length=2, max_length=64)
    actor_identifier: str | None = Field(default=None, max_length=200)
    source_ip: str | None = Field(default=None, max_length=64)
    target_resource: str | None = Field(default=None, max_length=255)
    asset_id: uuid.UUID | None = None
    action: str = Field(min_length=1, max_length=120)
    outcome: EventOutcome = "unknown"
    severity_hint: SeverityLevel = "info"
    is_synthetic: bool = False
    label: int | None = Field(default=None, ge=0, le=1)
    event_timestamp: datetime | None = None
    raw_payload: dict[str, Any] = Field(default_factory=dict)


class TelemetryIngestRequest(BaseModel):
    events: list[SecurityEventIn] = Field(min_length=1, max_length=500)


class TelemetryIngestResponse(BaseModel):
    ingested_count: int
    deduplicated_count: int
    total_workspace_events: int
    synthetic_count: int


class SecurityEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    asset_id: uuid.UUID | None
    event_source: str
    event_type: str
    actor_identifier: str | None
    source_ip: str | None
    target_resource: str | None
    action: str
    outcome: str
    severity_hint: str
    is_synthetic: bool
    label: int | None
    event_timestamp: datetime
    provenance_json: dict[str, Any]
    created_at: datetime


class SecurityEventListResponse(BaseModel):
    items: list[SecurityEventOut]
    total: int
    page: int
    page_size: int


class TrainModelsRequest(BaseModel):
    model_family: ModelFamily = "all"
    contamination: float = Field(default=0.12, ge=0.01, le=0.45)
    epochs: int = Field(default=35, ge=5, le=120)
    run_async: bool = False


class MLTrainingRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    triggered_by: uuid.UUID | None
    celery_task_id: str | None
    model_family: str
    status: str
    total_events_count: int
    train_count: int
    val_count: int
    test_count: int
    labelled_count: int
    dataset_summary_json: dict[str, Any]
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    duration_ms: int | None
    created_at: datetime


class MLModelVersionOut(BaseModel):
    """Public model metadata & metrics (explicitly omits internal storage filenames/paths)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    training_run_id: uuid.UUID | None
    model_name: str
    model_family: str
    version_tag: str
    framework: str
    scoring_kind: str
    feature_schema_version: str
    is_active: bool
    is_synthetic_baseline: bool
    hyperparameters_json: dict[str, Any]
    metrics_json: dict[str, Any]
    training_samples_count: int
    trained_at: datetime


class RunDetectionRequest(BaseModel):
    max_events: int = Field(default=250, ge=10, le=1000)
    anomaly_threshold: float = Field(default=0.62, ge=0.1, le=0.98)
    probability_threshold: float = Field(default=0.55, ge=0.1, le=0.98)
    run_async: bool = False


class RunDetectionResponse(BaseModel):
    events_scored: int
    detections_created: int
    detections_updated: int
    models_used: list[str]
    insufficient_data: bool
    notice: str | None = None


class ThreatDetectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    fingerprint: str
    model_version_id: uuid.UUID | None
    asset_id: uuid.UUID | None
    vulnerability_id: uuid.UUID | None
    attack_path_id: uuid.UUID | None
    title: str
    description: str
    detection_source: str
    signal_kind: str
    severity: str
    anomaly_score: float
    calibrated_probability: float | None
    aegis_risk_score: float
    confidence: float
    triage_status: str
    assigned_to_user_id: uuid.UUID | None
    investigation_notes: str | None
    feature_attributions_json: list[dict[str, Any]]
    evidence_json: dict[str, Any]
    correlated_cves_json: list[str]
    is_synthetic_demo: bool
    occurrence_count: int
    first_detected_at: datetime
    last_detected_at: datetime
    created_at: datetime
    updated_at: datetime


class DetectionTriageEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    detection_id: uuid.UUID
    actor_user_id: uuid.UUID | None
    from_status: str | None
    to_status: str
    note: str | None
    created_at: datetime


class ThreatDetectionDetailOut(ThreatDetectionOut):
    triage_history: list[DetectionTriageEventOut]


class ThreatDetectionListResponse(BaseModel):
    items: list[ThreatDetectionOut]
    total: int
    page: int
    page_size: int


class DetectionTriageUpdateRequest(BaseModel):
    triage_status: DetectionTriageStatus
    note: str | None = Field(default=None, max_length=2000)
    assigned_to_user_id: uuid.UUID | None = None


class BehavioralActorSummary(BaseModel):
    actor_identifier: str
    total_events: int
    failed_events: int
    failed_ratio: float
    distinct_ips: int
    off_hours_events: int


class BehavioralAssetSummary(BaseModel):
    asset_id: str | None
    asset_name: str
    total_events: int
    failed_events: int
    high_severity_events: int


class HourlyActivityPoint(BaseModel):
    hour_utc: int
    total_events: int
    failed_events: int


class TimelineTrendPoint(BaseModel):
    bucket: str
    total_events: int
    failed_events: int
    detections_count: int


class BehavioralAnalyticsResponse(BaseModel):
    workspace_id: uuid.UUID
    total_events: int
    synthetic_events_count: int
    failed_auth_count: int
    failed_auth_ratio: float
    off_hours_ratio: float
    insufficient_data: bool
    data_status_notice: str
    top_anomalous_actors: list[BehavioralActorSummary]
    asset_activity: list[BehavioralAssetSummary]
    hourly_distribution: list[HourlyActivityPoint]
    timeline: list[TimelineTrendPoint]
    detection_severity_counts: dict[str, int]
    active_models_count: int
    total_detections_count: int
    open_detections_count: int
    methodology_note: str

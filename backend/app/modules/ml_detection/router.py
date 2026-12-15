"""Workspace-scoped REST APIs for Phase 7 Telemetry, ML/DL Detection & Behavioral Analytics."""

import uuid

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.rate_limit import enforce_rate_limit
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission
from app.modules.ml_detection.analytics import compute_behavioral_analytics
from app.modules.ml_detection.schemas import (
    BehavioralAnalyticsResponse,
    DetectionTriageStatus,
    DetectionTriageUpdateRequest,
    EventOutcome,
    EventSource,
    MLModelVersionOut,
    MLTrainingRunOut,
    RunDetectionRequest,
    RunDetectionResponse,
    SecurityEventListResponse,
    SeverityLevel,
    TelemetryIngestRequest,
    TelemetryIngestResponse,
    ThreatDetectionDetailOut,
    ThreatDetectionListResponse,
    TrainModelsRequest,
)
from app.modules.ml_detection.service import (
    get_detection_detail,
    ingest_telemetry_csv,
    ingest_telemetry_events,
    list_detections,
    list_ml_models,
    list_telemetry_events,
    list_training_runs,
    sync_audit_logs_to_telemetry,
    trigger_ml_training,
    trigger_threat_detection,
    update_detection_triage,
)

router = APIRouter(
    prefix="/workspaces/{workspace_id}",
    tags=["ML/DL Threat Detection & Behavioral Analytics"],
)


@router.post(
    "/telemetry/ingest",
    response_model=TelemetryIngestResponse,
    summary="Ingest normalized security telemetry events",
)
def ingest_telemetry_route(
    workspace_id: uuid.UUID,
    payload: TelemetryIngestRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.TELEMETRY_INGEST)),
) -> TelemetryIngestResponse:
    return ingest_telemetry_events(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/telemetry/ingest-csv",
    response_model=TelemetryIngestResponse,
    summary="Upload bounded CSV telemetry events",
)
async def ingest_telemetry_csv_route(
    workspace_id: uuid.UUID,
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.TELEMETRY_INGEST)),
) -> TelemetryIngestResponse:
    return await ingest_telemetry_csv(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        file=file,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/telemetry/sync-audit",
    response_model=TelemetryIngestResponse,
    summary="Sync workspace audit records into normalized telemetry",
)
def sync_audit_telemetry_route(
    workspace_id: uuid.UUID,
    request: Request,
    limit: int = Query(default=250, ge=10, le=500),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.TELEMETRY_INGEST)),
) -> TelemetryIngestResponse:
    return sync_audit_logs_to_telemetry(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        limit=limit,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/telemetry/events",
    response_model=SecurityEventListResponse,
    summary="List normalized workspace telemetry events",
)
def list_telemetry_events_route(
    workspace_id: uuid.UUID,
    event_source: EventSource | None = Query(default=None),
    outcome: EventOutcome | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.TELEMETRY_READ)),
) -> SecurityEventListResponse:
    return list_telemetry_events(
        db,
        workspace_id=ctx.workspace.id,
        event_source=event_source,
        outcome=outcome,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/ml/analytics",
    response_model=BehavioralAnalyticsResponse,
    summary="Retrieve behavioral analytics over workspace security telemetry",
)
def behavioral_analytics_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_READ)),
) -> BehavioralAnalyticsResponse:
    return compute_behavioral_analytics(db, workspace_id=ctx.workspace.id)


@router.post(
    "/ml/train",
    response_model=MLTrainingRunOut,
    summary="Train and evaluate ML/DL threat detection models",
)
def train_ml_models_route(
    workspace_id: uuid.UUID,
    payload: TrainModelsRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_OPERATE)),
) -> MLTrainingRunOut:
    override = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(override, "settings", None)
    settings = app_settings if isinstance(app_settings, Settings) else get_settings()
    enforce_rate_limit(
        settings,
        bucket="ml_train",
        subject=f"{ctx.workspace.id}:{ctx.user.id}",
        limit=settings.mutation_rate_limit_per_minute,
    )
    return trigger_ml_training(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        request=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/ml/training-runs",
    response_model=list[MLTrainingRunOut],
    summary="List workspace ML/DL training runs",
)
def list_training_runs_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_READ)),
) -> list[MLTrainingRunOut]:
    return list_training_runs(db, workspace_id=ctx.workspace.id)


@router.get(
    "/ml/models",
    response_model=list[MLModelVersionOut],
    summary="List workspace ML/DL model versions and held-out evaluation metrics",
)
def list_ml_models_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_READ)),
) -> list[MLModelVersionOut]:
    return list_ml_models(db, workspace_id=ctx.workspace.id)


@router.post(
    "/ml/detect",
    response_model=RunDetectionResponse,
    summary="Execute ML/DL anomaly scoring and detection correlation",
)
def run_detection_route(
    workspace_id: uuid.UUID,
    payload: RunDetectionRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_OPERATE)),
) -> RunDetectionResponse:
    override = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(override, "settings", None)
    settings = app_settings if isinstance(app_settings, Settings) else get_settings()
    enforce_rate_limit(
        settings,
        bucket="ml_detect",
        subject=f"{ctx.workspace.id}:{ctx.user.id}",
        limit=settings.mutation_rate_limit_per_minute,
    )
    return trigger_threat_detection(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        request=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/ml/detections",
    response_model=ThreatDetectionListResponse,
    summary="List workspace threat detections",
)
def list_detections_route(
    workspace_id: uuid.UUID,
    severity: SeverityLevel | None = Query(default=None),
    triage_status: DetectionTriageStatus | None = Query(default=None),
    detection_source: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_READ)),
) -> ThreatDetectionListResponse:
    return list_detections(
        db,
        workspace_id=ctx.workspace.id,
        severity=severity,
        triage_status=triage_status,
        detection_source=detection_source,
        search=search,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/ml/detections/{detection_id}",
    response_model=ThreatDetectionDetailOut,
    summary="Retrieve threat detection detail, attributions, and triage history",
)
def detection_detail_route(
    workspace_id: uuid.UUID,
    detection_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_READ)),
) -> ThreatDetectionDetailOut:
    return get_detection_detail(
        db,
        workspace_id=ctx.workspace.id,
        detection_id=detection_id,
    )


@router.patch(
    "/ml/detections/{detection_id}/triage",
    response_model=ThreatDetectionDetailOut,
    summary="Update detection triage status, assignment, and analyst notes",
)
def triage_detection_route(
    workspace_id: uuid.UUID,
    detection_id: uuid.UUID,
    payload: DetectionTriageUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ML_OPERATE)),
) -> ThreatDetectionDetailOut:
    return update_detection_triage(
        db,
        workspace_id=ctx.workspace.id,
        detection_id=detection_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        ip_address=get_client_ip(request),
    )

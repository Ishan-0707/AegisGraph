"""Workspace-scoped REST & SSE APIs for Phase 8 Intel Correlation and AI Security Analyst."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.exceptions import AppError
from app.modules.ai_analyst.llm_client import check_analyst_rate_limit
from app.modules.ai_analyst.schemas import (
    AnalystAskResponse,
    AnalystSessionDetailOut,
    AnalystSessionOut,
    AskAnalystRequest,
    CorrelationRunRequest,
    CorrelationStatus,
    CorrelationSyncRunOut,
    CreateAnalystSessionRequest,
    EvidenceClassification,
    KnowledgeStatusResponse,
    ReindexKnowledgeRequest,
    ReindexKnowledgeResponse,
    SeverityLevel,
    ThreatCorrelationListResponse,
    ThreatCorrelationOut,
    ThreatCorrelationStatusUpdate,
    ThreatIntelOverviewResponse,
)
from app.modules.ai_analyst.service import (
    ask_analyst_question,
    create_analyst_session,
    export_session_markdown,
    get_analyst_session_detail,
    get_correlation_detail,
    get_knowledge_status,
    get_threat_intel_overview,
    list_analyst_sessions,
    list_correlation_sync_runs,
    list_correlations,
    stream_analyst_question,
    trigger_correlation_run,
    trigger_knowledge_reindex,
    update_correlation_status,
)
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission

router = APIRouter(
    prefix="/workspaces/{workspace_id}",
    tags=["Threat Intel Correlation & AI Security Analyst"],
)


@router.get(
    "/intel/overview",
    response_model=ThreatIntelOverviewResponse,
    summary="Retrieve workspace threat intelligence correlation overview and feed freshness",
)
def intel_overview_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_CORRELATE_READ)),
) -> ThreatIntelOverviewResponse:
    return get_threat_intel_overview(db, workspace_id=ctx.workspace.id)


@router.post(
    "/intel/correlate",
    response_model=CorrelationSyncRunOut,
    summary="Correlate workspace findings, KEV/EPSS/ATT&CK, ML detections, and attack paths",
)
def run_correlation_route(
    workspace_id: uuid.UUID,
    payload: CorrelationRunRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_CORRELATE_MANAGE)),
) -> CorrelationSyncRunOut:
    return trigger_correlation_run(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/intel/sync-runs",
    response_model=list[CorrelationSyncRunOut],
    summary="List recent workspace threat correlation runs",
)
def list_correlation_runs_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_CORRELATE_READ)),
) -> list[CorrelationSyncRunOut]:
    return list_correlation_sync_runs(db, workspace_id=ctx.workspace.id)


@router.get(
    "/intel/correlations",
    response_model=ThreatCorrelationListResponse,
    summary="List correlated intelligence signals with confidence and provenance filters",
)
def list_correlations_route(
    workspace_id: uuid.UUID,
    severity: SeverityLevel | None = Query(default=None),
    status_filter: CorrelationStatus | None = Query(default=None, alias="status"),
    classification: EvidenceClassification | None = Query(default=None),
    correlation_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_CORRELATE_READ)),
) -> ThreatCorrelationListResponse:
    return list_correlations(
        db,
        workspace_id=ctx.workspace.id,
        severity=severity,
        status_filter=status_filter,
        classification=classification,
        correlation_type=correlation_type,
        search=search,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/intel/correlations/{correlation_id}",
    response_model=ThreatCorrelationOut,
    summary="Retrieve threat correlation detail and evidence provenance",
)
def correlation_detail_route(
    workspace_id: uuid.UUID,
    correlation_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_CORRELATE_READ)),
) -> ThreatCorrelationOut:
    return get_correlation_detail(
        db,
        workspace_id=ctx.workspace.id,
        correlation_id=correlation_id,
    )


@router.patch(
    "/intel/correlations/{correlation_id}",
    response_model=ThreatCorrelationOut,
    summary="Update threat correlation lifecycle status and analyst notes",
)
def update_correlation_route(
    workspace_id: uuid.UUID,
    correlation_id: uuid.UUID,
    payload: ThreatCorrelationStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INTEL_CORRELATE_MANAGE)),
) -> ThreatCorrelationOut:
    return update_correlation_status(
        db,
        workspace_id=ctx.workspace.id,
        correlation_id=correlation_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/analyst/status",
    response_model=KnowledgeStatusResponse,
    summary="Retrieve workspace RAG index coverage and LLM provider status (never leaks secrets)",
)
def analyst_status_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_READ)),
) -> KnowledgeStatusResponse:
    return get_knowledge_status(db, workspace_id=ctx.workspace.id)


@router.post(
    "/analyst/reindex",
    response_model=ReindexKnowledgeResponse,
    summary="Rebuild workspace-isolated pgvector knowledge embeddings",
)
def reindex_knowledge_route(
    workspace_id: uuid.UUID,
    payload: ReindexKnowledgeRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_ASK)),
) -> ReindexKnowledgeResponse:
    return trigger_knowledge_reindex(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/analyst/sessions",
    response_model=list[AnalystSessionOut],
    summary="List workspace AI Security Analyst investigation sessions",
)
def list_sessions_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_READ)),
) -> list[AnalystSessionOut]:
    return list_analyst_sessions(db, workspace_id=ctx.workspace.id)


@router.post(
    "/analyst/sessions",
    response_model=AnalystSessionOut,
    status_code=201,
    summary="Create a persistent AI Security Analyst investigation session",
)
def create_session_route(
    workspace_id: uuid.UUID,
    payload: CreateAnalystSessionRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_ASK)),
) -> AnalystSessionOut:
    return create_analyst_session(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/analyst/sessions/{session_id}",
    response_model=AnalystSessionDetailOut,
    summary="Get full AI Security Analyst session messages and cited evidence",
)
def session_detail_route(
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_READ)),
) -> AnalystSessionDetailOut:
    return get_analyst_session_detail(
        db,
        workspace_id=ctx.workspace.id,
        session_id=session_id,
    )


@router.get(
    "/analyst/sessions/{session_id}/export",
    response_class=PlainTextResponse,
    summary="Export AI Security Analyst investigation summary as Markdown",
)
def export_session_route(
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_READ)),
) -> PlainTextResponse:
    md = export_session_markdown(
        db,
        workspace_id=ctx.workspace.id,
        session_id=session_id,
    )
    return PlainTextResponse(content=md, media_type="text/markdown")


@router.post(
    "/analyst/sessions/{session_id}/ask",
    response_model=AnalystAskResponse,
    summary="Ask a security question grounded in workspace RAG evidence",
)
async def ask_analyst_route(
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
    payload: AskAnalystRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_ASK)),
) -> AnalystAskResponse:
    settings_state = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(settings_state, "settings", None)
    resolved_settings = app_settings if isinstance(app_settings, Settings) else get_settings()
    return await ask_analyst_question(
        db,
        workspace_id=ctx.workspace.id,
        session_id=session_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        settings=resolved_settings,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/analyst/sessions/{session_id}/ask/stream",
    summary="Stream grounded AI Security Analyst response over Server-Sent Events (SSE)",
)
async def stream_analyst_route(
    workspace_id: uuid.UUID,
    session_id: uuid.UUID,
    payload: AskAnalystRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ANALYST_ASK)),
) -> StreamingResponse:
    settings_state = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(settings_state, "settings", None)
    resolved_settings = app_settings if isinstance(app_settings, Settings) else get_settings()
    allowed = await run_in_threadpool(
        check_analyst_rate_limit,
        resolved_settings,
        workspace_id=str(ctx.workspace.id),
        user_id=str(ctx.user.id),
    )
    if not allowed:
        raise AppError(
            "Analyst query rate limit exceeded. Wait a moment before asking again.",
            code="rate_limit_exceeded",
            status_code=429,
        )
    return StreamingResponse(
        stream_analyst_question(
            db,
            workspace_id=ctx.workspace.id,
            session_id=session_id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            payload=payload,
            settings=resolved_settings,
            skip_rate_limit=True,
            ip_address=get_client_ip(request),
            is_disconnected=request.is_disconnected,
        ),
        media_type="text/event-stream",
    )

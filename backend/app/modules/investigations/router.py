"""Workspace-scoped API endpoints for Security Investigation Management."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.exceptions import AppError
from app.modules.ai_analyst.llm_client import check_analyst_rate_limit
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
    require_permissions,
)
from app.modules.auth.rbac import Permission
from app.modules.investigations.schemas import (
    AddInvestigationNoteRequest,
    CreateInvestigationRequest,
    InvestigationAiSummaryResponse,
    InvestigationDetailOut,
    InvestigationListResponse,
    InvestigationOverviewResponse,
    InvestigationSeverity,
    InvestigationStatus,
    LinkEntityRequest,
    UpdateInvestigationRequest,
)
from app.modules.investigations.service import (
    add_investigation_note_service,
    create_investigation_service,
    generate_investigation_ai_summary_service,
    get_investigation_detail_service,
    get_investigation_overview_service,
    link_entity_to_investigation_service,
    list_investigations_service,
    unlink_entity_from_investigation_service,
    update_investigation_service,
)

router = APIRouter(
    prefix="/workspaces/{workspace_id}/investigations",
    tags=["Investigations"],
)


@router.get(
    "/overview",
    response_model=InvestigationOverviewResponse,
    summary="Get investigation counts and linkable workspace records",
)
def investigation_overview_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_READ)),
) -> InvestigationOverviewResponse:
    return get_investigation_overview_service(db, workspace_id=ctx.workspace.id)


@router.get(
    "",
    response_model=InvestigationListResponse,
    summary="List security investigations in the workspace",
)
def list_investigations_route(
    workspace_id: uuid.UUID,
    status: InvestigationStatus | None = Query(default=None),
    severity: InvestigationSeverity | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_READ)),
) -> InvestigationListResponse:
    return list_investigations_service(
        db,
        workspace_id=ctx.workspace.id,
        status_filter=status,
        severity_filter=severity,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.post(
    "",
    response_model=InvestigationDetailOut,
    status_code=201,
    summary="Open a new security investigation",
)
def create_investigation_route(
    workspace_id: uuid.UUID,
    payload: CreateInvestigationRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_MANAGE)),
) -> InvestigationDetailOut:
    return create_investigation_service(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{investigation_id}",
    response_model=InvestigationDetailOut,
    summary="Get full investigation details, linked entities, and timeline activity",
)
def get_investigation_detail_route(
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_READ)),
) -> InvestigationDetailOut:
    return get_investigation_detail_service(
        db, workspace_id=ctx.workspace.id, investigation_id=investigation_id
    )


@router.patch(
    "/{investigation_id}",
    response_model=InvestigationDetailOut,
    summary="Update investigation status, assignment, conclusion, or remediation decision",
)
def update_investigation_route(
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID,
    payload: UpdateInvestigationRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_MANAGE)),
) -> InvestigationDetailOut:
    return update_investigation_service(
        db,
        workspace_id=ctx.workspace.id,
        investigation_id=investigation_id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/{investigation_id}/links",
    response_model=InvestigationDetailOut,
    status_code=201,
    summary="Link an asset, vuln, path, detection, correlation, simulation, or evidence",
)
def link_entity_route(
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID,
    payload: LinkEntityRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_MANAGE)),
) -> InvestigationDetailOut:
    return link_entity_to_investigation_service(
        db,
        workspace_id=ctx.workspace.id,
        investigation_id=investigation_id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.delete(
    "/{investigation_id}/links/{link_id}",
    response_model=InvestigationDetailOut,
    summary="Remove a link from an investigation without deleting the underlying security record",
)
def unlink_entity_route(
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID,
    link_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_MANAGE)),
) -> InvestigationDetailOut:
    return unlink_entity_from_investigation_service(
        db,
        workspace_id=workspace_id,
        investigation_id=investigation_id,
        link_id=link_id,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/{investigation_id}/notes",
    response_model=InvestigationDetailOut,
    status_code=201,
    summary="Append an analyst note to an investigation timeline",
)
def add_investigation_note_route(
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID,
    payload: AddInvestigationNoteRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.INVESTIGATION_MANAGE)),
) -> InvestigationDetailOut:
    return add_investigation_note_service(
        db,
        workspace_id=ctx.workspace.id,
        investigation_id=investigation_id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/{investigation_id}/ai-summary",
    response_model=InvestigationAiSummaryResponse,
    summary="Generate an evidence-grounded AI Analyst summary for the investigation",
)
async def generate_investigation_ai_summary_route(
    workspace_id: uuid.UUID,
    investigation_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(
        require_permissions(Permission.INVESTIGATION_MANAGE, Permission.ANALYST_ASK)
    ),
) -> InvestigationAiSummaryResponse:
    settings_state = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(settings_state, "settings", None)
    resolved_settings = app_settings if isinstance(app_settings, Settings) else get_settings()
    if not check_analyst_rate_limit(
        resolved_settings,
        workspace_id=str(ctx.workspace.id),
        user_id=str(ctx.user.id),
    ):
        raise AppError(
            "AI summary rate limit exceeded. Please wait before submitting another request.",
            code="analyst_rate_limited",
            status_code=429,
        )
    return await generate_investigation_ai_summary_service(
        db,
        workspace_id=ctx.workspace.id,
        investigation_id=investigation_id,
        actor=ctx.user,
        settings=resolved_settings,
        ip_address=get_client_ip(request),
    )

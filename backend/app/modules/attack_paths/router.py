"""Workspace-scoped REST APIs for Phase 6A Attack Path Analysis & Risk Engine."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.modules.attack_paths.schemas import (
    AttackPathAnalysisRunOut,
    AttackPathAnalyzeRequest,
    AttackPathDashboardResponse,
    AttackPathDetailOut,
    AttackPathExplanationResponse,
    AttackPathListResponse,
    AttackPathRiskBreakdownResponse,
    ChokepointOut,
    CrownJewelOut,
    CrownJewelUpsertRequest,
    EntryPointOut,
    EntryPointUpsertRequest,
    PathClassification,
    PathRiskLevel,
    RemediationCategory,
    RemediationOut,
)
from app.modules.attack_paths.service import (
    detect_entry_points_service,
    get_analysis_run_detail,
    get_attack_path_dashboard,
    get_attack_path_detail,
    get_attack_path_explanation,
    get_attack_path_risk_breakdown,
    list_analysis_runs,
    list_candidate_paths,
    list_chokepoints,
    list_crown_jewels,
    list_entry_points,
    list_remediations,
    trigger_attack_path_analysis,
    upsert_crown_jewel_service,
    upsert_entry_point_service,
)
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission

router = APIRouter(
    prefix="/workspaces/{workspace_id}/attack-paths",
    tags=["Attack Path Analysis & Risk Engine"],
)


@router.get(
    "/dashboard",
    response_model=AttackPathDashboardResponse,
    summary="Retrieve executive attack-path risk dashboard metrics",
)
def dashboard_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> AttackPathDashboardResponse:
    return get_attack_path_dashboard(db, workspace_id=ctx.workspace.id)


@router.get(
    "/entry-points",
    response_model=list[EntryPointOut],
    summary="List workspace entry-point classifications",
)
def list_entry_points_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> list[EntryPointOut]:
    return list_entry_points(db, workspace_id=ctx.workspace.id)


@router.post(
    "/entry-points/detect",
    response_model=list[EntryPointOut],
    summary="Auto-identify candidate entry points from explicit tags and vulnerability intel",
)
def detect_entry_points_route(
    workspace_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_MANAGE)),
) -> list[EntryPointOut]:
    return detect_entry_points_service(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.put(
    "/entry-points/{node_key}",
    response_model=EntryPointOut,
    summary="Set or remove manual entry-point classification for an entity",
)
def upsert_entry_point_route(
    workspace_id: uuid.UUID,
    node_key: str,
    payload: EntryPointUpsertRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_MANAGE)),
) -> EntryPointOut:
    return upsert_entry_point_service(
        db,
        workspace_id=ctx.workspace.id,
        node_key=node_key,
        payload=payload,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/crown-jewels",
    response_model=list[CrownJewelOut],
    summary="List workspace crown-jewel designations",
)
def list_crown_jewels_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> list[CrownJewelOut]:
    return list_crown_jewels(db, workspace_id=ctx.workspace.id)


@router.put(
    "/crown-jewels/{node_key}",
    response_model=CrownJewelOut,
    summary="Designate or remove crown-jewel status on an asset or resource",
)
def upsert_crown_jewel_route(
    workspace_id: uuid.UUID,
    node_key: str,
    payload: CrownJewelUpsertRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_MANAGE)),
) -> CrownJewelOut:
    return upsert_crown_jewel_service(
        db,
        workspace_id=ctx.workspace.id,
        node_key=node_key,
        payload=payload,
        actor=ctx.user,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/analyze",
    response_model=AttackPathAnalysisRunOut,
    summary="Run bounded multi-hop attack-path analysis for the workspace",
)
def analyze_attack_paths_route(
    workspace_id: uuid.UUID,
    request: Request,
    payload: AttackPathAnalyzeRequest = AttackPathAnalyzeRequest(),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_MANAGE)),
) -> AttackPathAnalysisRunOut:
    return trigger_attack_path_analysis(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/runs",
    response_model=list[AttackPathAnalysisRunOut],
    summary="List workspace attack-path analysis run history",
)
def list_runs_route(
    workspace_id: uuid.UUID,
    limit: int = Query(default=15, ge=1, le=50),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> list[AttackPathAnalysisRunOut]:
    return list_analysis_runs(db, workspace_id=ctx.workspace.id, limit=limit)


@router.get(
    "/runs/{run_id}",
    response_model=AttackPathAnalysisRunOut,
    summary="Retrieve specific attack-path analysis run status and metrics",
)
def get_run_route(
    workspace_id: uuid.UUID,
    run_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> AttackPathAnalysisRunOut:
    return get_analysis_run_detail(db, workspace_id=ctx.workspace.id, run_id=run_id)


@router.get(
    "/chokepoints",
    response_model=list[ChokepointOut],
    summary="List shared chokepoints across candidate attack paths",
)
def list_chokepoints_route(
    workspace_id: uuid.UUID,
    analysis_run_id: uuid.UUID | None = Query(default=None),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> list[ChokepointOut]:
    return list_chokepoints(db, workspace_id=ctx.workspace.id, analysis_run_id=analysis_run_id)


@router.get(
    "/remediations",
    response_model=list[RemediationOut],
    summary="List evidence-supported and best-practice remediation recommendations",
)
def list_remediations_route(
    workspace_id: uuid.UUID,
    analysis_run_id: uuid.UUID | None = Query(default=None),
    category: RemediationCategory | None = Query(default=None),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> list[RemediationOut]:
    return list_remediations(
        db,
        workspace_id=ctx.workspace.id,
        analysis_run_id=analysis_run_id,
        category=category,
    )


@router.get(
    "",
    response_model=AttackPathListResponse,
    summary="List ranked candidate attack paths for the active analysis run",
)
def list_paths_route(
    workspace_id: uuid.UUID,
    analysis_run_id: uuid.UUID | None = Query(default=None),
    risk_level: PathRiskLevel | None = Query(default=None),
    classification: PathClassification | None = Query(default=None),
    min_score: float | None = Query(default=None, ge=0.0, le=100.0),
    chokepoint_node_id: uuid.UUID | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> AttackPathListResponse:
    return list_candidate_paths(
        db,
        workspace_id=ctx.workspace.id,
        analysis_run_id=analysis_run_id,
        risk_level=risk_level,
        classification=classification,
        min_score=min_score,
        chokepoint_node_id=chokepoint_node_id,
        search=search,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{path_id}",
    response_model=AttackPathDetailOut,
    summary="Retrieve candidate attack path details, steps, chokepoints, and remediations",
)
def get_path_detail_route(
    workspace_id: uuid.UUID,
    path_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> AttackPathDetailOut:
    return get_attack_path_detail(db, workspace_id=ctx.workspace.id, path_id=path_id)


@router.get(
    "/{path_id}/explanation",
    response_model=AttackPathExplanationResponse,
    summary="Retrieve step-by-step provenance explanation and uncertainty summary",
)
def get_path_explanation_route(
    workspace_id: uuid.UUID,
    path_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> AttackPathExplanationResponse:
    return get_attack_path_explanation(db, workspace_id=ctx.workspace.id, path_id=path_id)


@router.get(
    "/{path_id}/risk-breakdown",
    response_model=AttackPathRiskBreakdownResponse,
    summary="Retrieve deterministic risk score components and methodology disclaimer",
)
def get_path_risk_breakdown_route(
    workspace_id: uuid.UUID,
    path_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ATTACK_PATH_READ)),
) -> AttackPathRiskBreakdownResponse:
    return get_attack_path_risk_breakdown(db, workspace_id=ctx.workspace.id, path_id=path_id)

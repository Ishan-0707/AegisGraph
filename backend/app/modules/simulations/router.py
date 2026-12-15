"""Workspace-scoped API endpoints for Security Posture Simulation Engine."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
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
from app.modules.simulations.schemas import (
    CreateSimulationRequest,
    ScenarioType,
    SimulationOptionsResponse,
    SimulationRunListResponse,
    SimulationRunOut,
)
from app.modules.simulations.service import (
    create_simulation_service,
    get_simulation_options_service,
    get_simulation_service,
    list_simulations_service,
    rerun_simulation_service,
)

router = APIRouter(
    prefix="/workspaces/{workspace_id}/simulations",
    tags=["Security Simulations"],
)


@router.get(
    "/options",
    response_model=SimulationOptionsResponse,
    summary="List live workspace assets, vulnerabilities, and edges available for simulation",
)
def get_simulation_options_route(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SIMULATION_READ)),
) -> SimulationOptionsResponse:
    return get_simulation_options_service(db, workspace_id=ctx.workspace.id)


@router.get(
    "",
    response_model=SimulationRunListResponse,
    summary="List security posture simulations in the workspace",
)
def list_simulations_route(
    workspace_id: uuid.UUID,
    scenario_type: ScenarioType | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SIMULATION_READ)),
) -> SimulationRunListResponse:
    return list_simulations_service(
        db,
        workspace_id=ctx.workspace.id,
        scenario_type=scenario_type,
        limit=limit,
        offset=offset,
    )


@router.post(
    "",
    response_model=SimulationRunOut,
    status_code=201,
    summary="Create and execute an isolated non-destructive security posture simulation",
)
def create_simulation_route(
    workspace_id: uuid.UUID,
    payload: CreateSimulationRequest,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SIMULATION_RUN)),
) -> SimulationRunOut:
    override = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(override, "settings", None)
    settings = app_settings if isinstance(app_settings, Settings) else get_settings()
    enforce_rate_limit(
        settings,
        bucket="simulation_run",
        subject=f"{ctx.workspace.id}:{ctx.user.id}",
        limit=settings.mutation_rate_limit_per_minute,
    )
    return create_simulation_service(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{simulation_id}",
    response_model=SimulationRunOut,
    summary="Get baseline vs simulated results and delta metrics for a simulation run",
)
def get_simulation_route(
    workspace_id: uuid.UUID,
    simulation_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SIMULATION_READ)),
) -> SimulationRunOut:
    return get_simulation_service(
        db,
        workspace_id=ctx.workspace.id,
        simulation_id=simulation_id,
    )


@router.post(
    "/{simulation_id}/rerun",
    response_model=SimulationRunOut,
    status_code=201,
    summary="Re-execute a simulation scenario against the current workspace baseline snapshot",
)
def rerun_simulation_route(
    workspace_id: uuid.UUID,
    simulation_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.SIMULATION_RUN)),
) -> SimulationRunOut:
    override = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(override, "settings", None)
    settings = app_settings if isinstance(app_settings, Settings) else get_settings()
    enforce_rate_limit(
        settings,
        bucket="simulation_run",
        subject=f"{ctx.workspace.id}:{ctx.user.id}",
        limit=settings.mutation_rate_limit_per_minute,
    )
    return rerun_simulation_service(
        db,
        workspace_id=ctx.workspace.id,
        simulation_id=simulation_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        ip_address=get_client_ip(request),
    )

"""Workspace-scoped asset inventory HTTP routes."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.modules.assets.schemas import (
    AssetCreate,
    AssetCriticality,
    AssetEnvironment,
    AssetListResponse,
    AssetOut,
    AssetSummary,
    AssetType,
    AssetUpdate,
)
from app.modules.assets.service import (
    create_asset,
    delete_or_archive_asset,
    get_asset_or_404,
    get_workspace_asset_summary,
    list_assets,
    update_asset,
)
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission

router = APIRouter(prefix="/workspaces/{workspace_id}/assets", tags=["Assets"])


@router.get(
    "",
    response_model=AssetListResponse,
    summary="List, search, filter, and paginate workspace assets",
)
def get_assets(
    workspace_id: uuid.UUID,
    q: str | None = Query(default=None, max_length=160),
    asset_type: AssetType | None = Query(default=None),
    environment: AssetEnvironment | None = Query(default=None),
    criticality: AssetCriticality | None = Query(default=None),
    include_archived: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ASSET_READ)),
    db: Session = Depends(get_db),
) -> AssetListResponse:
    return list_assets(
        db,
        workspace_id=ctx.workspace.id,
        q=q,
        asset_type=asset_type,
        environment=environment,
        criticality=criticality,
        include_archived=include_archived,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/summary",
    response_model=AssetSummary,
    summary="Get workspace-specific asset counts by category, criticality, and environment",
)
def get_assets_summary(
    workspace_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_permission(Permission.ASSET_READ)),
    db: Session = Depends(get_db),
) -> AssetSummary:
    return get_workspace_asset_summary(db, workspace_id=ctx.workspace.id)


@router.post(
    "",
    response_model=AssetOut,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new asset in the workspace",
)
def create_new_asset(
    workspace_id: uuid.UUID,
    payload: AssetCreate,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.ASSET_WRITE)),
    db: Session = Depends(get_db),
) -> AssetOut:
    return create_asset(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{asset_id}",
    response_model=AssetOut,
    summary="Get detailed information for a workspace asset",
)
def get_asset_detail(
    workspace_id: uuid.UUID,
    asset_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_permission(Permission.ASSET_READ)),
    db: Session = Depends(get_db),
) -> AssetOut:
    asset = get_asset_or_404(db, workspace_id=ctx.workspace.id, asset_id=asset_id)
    return AssetOut.model_validate(asset)


@router.patch(
    "/{asset_id}",
    response_model=AssetOut,
    summary="Update a workspace asset",
)
def patch_asset(
    workspace_id: uuid.UUID,
    asset_id: uuid.UUID,
    payload: AssetUpdate,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.ASSET_WRITE)),
    db: Session = Depends(get_db),
) -> AssetOut:
    return update_asset(
        db,
        workspace_id=ctx.workspace.id,
        asset_id=asset_id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.delete(
    "/{asset_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Archive or permanently delete a workspace asset",
)
def delete_asset(
    workspace_id: uuid.UUID,
    asset_id: uuid.UUID,
    request: Request,
    permanent: bool = Query(default=False),
    ctx: WorkspaceContext = Depends(require_permission(Permission.ASSET_DELETE)),
    db: Session = Depends(get_db),
) -> Response:
    delete_or_archive_asset(
        db,
        workspace_id=ctx.workspace.id,
        asset_id=asset_id,
        actor=ctx.user,
        permanent=permanent,
        ip_address=get_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

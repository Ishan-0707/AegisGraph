"""Workspace CRUD and RBAC membership HTTP routes."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    get_current_user,
    require_permission,
)
from app.modules.auth.models import User
from app.modules.auth.rbac import Permission
from app.modules.workspaces.schemas import (
    MemberAddRequest,
    MemberOut,
    MemberUpdateRoleRequest,
    WorkspaceCreate,
    WorkspaceOut,
    WorkspaceUpdate,
)
from app.modules.workspaces.service import (
    add_member,
    create_workspace,
    delete_or_archive_workspace,
    get_workspace_detail,
    list_members,
    list_user_workspaces,
    remove_member,
    update_member_role,
    update_workspace,
)

router = APIRouter(prefix="/workspaces", tags=["Workspaces"])


@router.get("", response_model=list[WorkspaceOut], summary="List accessible workspaces")
def list_workspaces(
    include_archived: bool = Query(default=False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[WorkspaceOut]:
    return list_user_workspaces(db, user=user, include_archived=include_archived)


@router.post(
    "",
    response_model=WorkspaceOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new workspace",
)
def create_new_workspace(
    payload: WorkspaceCreate,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> WorkspaceOut:
    return create_workspace(
        db,
        user=user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{workspace_id}",
    response_model=WorkspaceOut,
    summary="Get workspace details",
)
def get_workspace(
    workspace_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_permission(Permission.WORKSPACE_READ)),
    db: Session = Depends(get_db),
) -> WorkspaceOut:
    return get_workspace_detail(
        db,
        workspace=ctx.workspace,
        role=ctx.role,
        user=ctx.user,
    )


@router.patch(
    "/{workspace_id}",
    response_model=WorkspaceOut,
    summary="Update workspace settings",
)
def patch_workspace(
    workspace_id: uuid.UUID,
    payload: WorkspaceUpdate,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.WORKSPACE_UPDATE)),
    db: Session = Depends(get_db),
) -> WorkspaceOut:
    return update_workspace(
        db,
        workspace=ctx.workspace,
        role=ctx.role,
        user=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.delete(
    "/{workspace_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Archive or permanently delete a workspace (Owner only)",
)
def delete_workspace(
    workspace_id: uuid.UUID,
    request: Request,
    permanent: bool = Query(default=False),
    ctx: WorkspaceContext = Depends(require_permission(Permission.WORKSPACE_DELETE_OR_ARCHIVE)),
    db: Session = Depends(get_db),
) -> Response:
    delete_or_archive_workspace(
        db,
        workspace=ctx.workspace,
        user=ctx.user,
        permanent=permanent,
        ip_address=get_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{workspace_id}/members",
    response_model=list[MemberOut],
    summary="List workspace members",
)
def get_members(
    workspace_id: uuid.UUID,
    ctx: WorkspaceContext = Depends(require_permission(Permission.MEMBER_READ)),
    db: Session = Depends(get_db),
) -> list[MemberOut]:
    return list_members(db, workspace_id=ctx.workspace.id)


@router.post(
    "/{workspace_id}/members",
    response_model=MemberOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add a user to a workspace with an RBAC role",
)
def create_member(
    workspace_id: uuid.UUID,
    payload: MemberAddRequest,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.MEMBER_MANAGE)),
    db: Session = Depends(get_db),
) -> MemberOut:
    return add_member(
        db,
        workspace=ctx.workspace,
        actor=ctx.user,
        actor_role=ctx.role,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.patch(
    "/{workspace_id}/members/{member_id}",
    response_model=MemberOut,
    summary="Update a workspace member's role",
)
def patch_member_role(
    workspace_id: uuid.UUID,
    member_id: uuid.UUID,
    payload: MemberUpdateRoleRequest,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.MEMBER_MANAGE)),
    db: Session = Depends(get_db),
) -> MemberOut:
    return update_member_role(
        db,
        workspace=ctx.workspace,
        member_id=member_id,
        actor=ctx.user,
        actor_role=ctx.role,
        payload=payload,
        ip_address=get_client_ip(request),
    )


@router.delete(
    "/{workspace_id}/members/{member_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove a member from a workspace",
)
def delete_member(
    workspace_id: uuid.UUID,
    member_id: uuid.UUID,
    request: Request,
    ctx: WorkspaceContext = Depends(require_permission(Permission.MEMBER_MANAGE)),
    db: Session = Depends(get_db),
) -> Response:
    remove_member(
        db,
        workspace=ctx.workspace,
        member_id=member_id,
        actor=ctx.user,
        actor_role=ctx.role,
        ip_address=get_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

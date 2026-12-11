"""Permission-controlled audit log API endpoints."""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.modules.audit.schemas import AuditLogListResponse
from app.modules.audit.service import list_workspace_audit_logs
from app.modules.auth.dependencies import WorkspaceContext, require_permission
from app.modules.auth.rbac import Permission

router = APIRouter(prefix="/workspaces/{workspace_id}/audit-logs", tags=["Audit Logs"])


@router.get(
    "",
    response_model=AuditLogListResponse,
    summary="List security and administrative audit logs for a workspace",
)
def get_workspace_audit_logs(
    workspace_id: uuid.UUID,
    action: str | None = Query(default=None, max_length=80),
    resource_type: str | None = Query(default=None, max_length=50),
    outcome: str | None = Query(default=None, max_length=16),
    actor_email: str | None = Query(default=None, max_length=255),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    ctx: WorkspaceContext = Depends(require_permission(Permission.AUDIT_READ)),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Return workspace-scoped audit events (restricted to Owner and Admin roles)."""
    return list_workspace_audit_logs(
        db,
        workspace_id=ctx.workspace.id,
        action=action,
        resource_type=resource_type,
        outcome=outcome,
        actor_email=actor_email,
        page=page,
        page_size=page_size,
    )

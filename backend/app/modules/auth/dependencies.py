"""FastAPI dependencies for authentication, workspace isolation, and RBAC."""

import ipaddress
import uuid
from dataclasses import dataclass

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.exceptions import AppError
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.auth.rbac import Permission, WorkspaceRole, has_permission
from app.modules.auth.security import decode_token
from app.modules.workspaces.models import Workspace, WorkspaceMembership

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class WorkspaceContext:
    """Authenticated user's verified workspace context and RBAC role."""

    user: User
    workspace: Workspace
    membership: WorkspaceMembership
    role: WorkspaceRole


def _is_trusted_proxy(peer_host: str | None, trusted_proxies: list[str]) -> bool:
    if not peer_host or not trusted_proxies:
        return False
    try:
        peer_ip = ipaddress.ip_address(peer_host)
    except ValueError:
        return peer_host in trusted_proxies
    for candidate in trusted_proxies:
        raw = candidate.strip()
        if not raw:
            continue
        try:
            if "/" in raw:
                if peer_ip in ipaddress.ip_network(raw, strict=False):
                    return True
            elif peer_ip == ipaddress.ip_address(raw):
                return True
        except ValueError:
            continue
    return False


def get_client_ip(request: Request) -> str | None:
    """Extract client IP, walking X-Forwarded-For right-to-left only from trusted proxies."""
    peer_host = request.client.host if request.client else None
    settings = getattr(getattr(request, "app", None), "state", None)
    app_settings = getattr(settings, "settings", None)
    trusted_proxies = list(getattr(app_settings, "trusted_proxy_ips", []) or [])
    if _is_trusted_proxy(peer_host, trusted_proxies):
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            hops = [part.strip() for part in forwarded.split(",") if part.strip()]
            for hop in reversed(hops):
                if _is_trusted_proxy(hop, trusted_proxies):
                    continue
                try:
                    ipaddress.ip_address(hop.split("%", 1)[0])
                    return hop[:45]
                except ValueError:
                    break
    if peer_host:
        return peer_host[:45]
    return None


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Validate Bearer JWT access token and return the active user."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AppError(
            "Authentication credentials were not provided.",
            code="authentication_required",
            status_code=401,
        )

    payload = decode_token(
        credentials.credentials,
        expected_type="access",
        settings=request.app.state.settings,
    )

    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise AppError("Invalid token subject.", code="invalid_token", status_code=401) from exc

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise AppError(
            "Authenticated user account is unavailable.",
            code="user_inactive_or_missing",
            status_code=401,
        )
    return user


def get_workspace_context(
    workspace_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> WorkspaceContext:
    """Verify workspace exists and current user holds an active membership.

    Returns 404 (not 403) when the user is not a member or the workspace does not
    exist so callers cannot enumerate whether another tenant's workspace ID exists.
    """
    row = db.execute(
        select(Workspace, WorkspaceMembership)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .where(
            Workspace.id == workspace_id,
            WorkspaceMembership.user_id == user.id,
        )
    ).first()

    if row is None:
        record_audit_event(
            db,
            action="authz.workspace_access_denied",
            resource_type="workspace",
            resource_id=str(workspace_id),
            outcome="denied",
            actor_user_id=user.id,
            actor_email=user.email,
            metadata={"path": request.url.path, "method": request.method},
            ip_address=get_client_ip(request),
            commit=True,
        )
        raise AppError("Workspace not found.", code="workspace_not_found", status_code=404)

    workspace, membership = row
    return WorkspaceContext(
        user=user,
        workspace=workspace,
        membership=membership,
        role=WorkspaceRole(membership.role),
    )


def require_permissions(*permissions: Permission):
    """Build a FastAPI dependency enforcing every listed workspace RBAC permission."""

    def _dependency(
        request: Request,
        ctx: WorkspaceContext = Depends(get_workspace_context),
        db: Session = Depends(get_db),
    ) -> WorkspaceContext:
        missing = [perm for perm in permissions if not has_permission(ctx.role, perm)]
        if missing:
            record_audit_event(
                db,
                action="authz.permission_denied",
                resource_type="workspace",
                resource_id=str(ctx.workspace.id),
                outcome="denied",
                workspace_id=ctx.workspace.id,
                actor_user_id=ctx.user.id,
                actor_email=ctx.user.email,
                metadata={
                    "required_permission": missing[0].value,
                    "missing_permissions": [perm.value for perm in missing],
                    "actor_role": ctx.role.value,
                    "path": request.url.path,
                    "method": request.method,
                },
                ip_address=get_client_ip(request),
                commit=True,
            )
            raise AppError(
                "You do not have permission to perform this action in this workspace.",
                code="insufficient_permissions",
                status_code=403,
            )
        return ctx

    return _dependency


def require_permission(permission: Permission):
    """Build a FastAPI dependency enforcing a specific workspace RBAC permission."""
    return require_permissions(permission)

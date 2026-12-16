"""Workspace lifecycle, membership, and last-owner safeguard service."""

import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.modules.assets.models import Asset
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.auth.rbac import WorkspaceRole, can_manage_target_role
from app.modules.vuln_intel.models import IntelSyncRun
from app.modules.workspaces.models import Workspace, WorkspaceMembership
from app.modules.workspaces.schemas import (
    MemberAddRequest,
    MemberOut,
    MemberUpdateRoleRequest,
    WorkspaceCreate,
    WorkspaceOut,
    WorkspaceUpdate,
)


def _generate_slug(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "workspace"
    return f"{base[:64]}-{uuid.uuid4().hex[:6]}"


def _serialize_workspace(
    db: Session,
    *,
    workspace: Workspace,
    role: WorkspaceRole,
    user: User,
) -> WorkspaceOut:
    member_count = (
        db.scalar(
            select(func.count())
            .select_from(WorkspaceMembership)
            .where(WorkspaceMembership.workspace_id == workspace.id)
        )
        or 0
    )
    asset_count = (
        db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(Asset.workspace_id == workspace.id, Asset.is_archived.is_(False))
        )
        or 0
    )
    return WorkspaceOut(
        id=workspace.id,
        name=workspace.name,
        slug=workspace.slug,
        description=workspace.description,
        is_archived=workspace.is_archived,
        archived_at=workspace.archived_at,
        created_by=workspace.created_by,
        created_at=workspace.created_at,
        updated_at=workspace.updated_at,
        my_role=role,
        is_default=user.default_workspace_id == workspace.id,
        member_count=int(member_count),
        asset_count=int(asset_count),
    )


def list_user_workspaces(
    db: Session,
    *,
    user: User,
    include_archived: bool = False,
) -> list[WorkspaceOut]:
    """List workspaces the user belongs to."""
    stmt = (
        select(Workspace, WorkspaceMembership)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .where(WorkspaceMembership.user_id == user.id)
        .order_by(Workspace.created_at.asc())
    )
    if not include_archived:
        stmt = stmt.where(Workspace.is_archived.is_(False))

    rows = db.execute(stmt).all()
    if not rows:
        return []

    ws_ids = [ws.id for ws, _ in rows]
    member_counts = dict(
        db.execute(
            select(WorkspaceMembership.workspace_id, func.count())
            .where(WorkspaceMembership.workspace_id.in_(ws_ids))
            .group_by(WorkspaceMembership.workspace_id)
        ).all()
    )
    asset_counts = dict(
        db.execute(
            select(Asset.workspace_id, func.count())
            .where(Asset.workspace_id.in_(ws_ids), Asset.is_archived.is_(False))
            .group_by(Asset.workspace_id)
        ).all()
    )

    return [
        WorkspaceOut(
            id=ws.id,
            name=ws.name,
            slug=ws.slug,
            description=ws.description,
            is_archived=ws.is_archived,
            archived_at=ws.archived_at,
            created_by=ws.created_by,
            created_at=ws.created_at,
            updated_at=ws.updated_at,
            my_role=WorkspaceRole(membership.role),
            is_default=user.default_workspace_id == ws.id,
            member_count=int(member_counts.get(ws.id, 0)),
            asset_count=int(asset_counts.get(ws.id, 0)),
        )
        for ws, membership in rows
    ]


def create_workspace(
    db: Session,
    *,
    user: User,
    payload: WorkspaceCreate,
    ip_address: str | None = None,
) -> WorkspaceOut:
    """Create a workspace and assign creator as Owner."""
    workspace = Workspace(
        name=payload.name,
        slug=_generate_slug(payload.name),
        description=payload.description.strip() if payload.description else None,
        created_by=user.id,
    )
    db.add(workspace)
    db.flush()

    membership = WorkspaceMembership(
        workspace_id=workspace.id,
        user_id=user.id,
        role=WorkspaceRole.OWNER.value,
    )
    db.add(membership)

    if payload.set_as_default or user.default_workspace_id is None:
        user.default_workspace_id = workspace.id

    record_audit_event(
        db,
        action="workspace.created",
        resource_type="workspace",
        resource_id=str(workspace.id),
        outcome="success",
        workspace_id=workspace.id,
        actor_user_id=user.id,
        actor_email=user.email,
        metadata={"name": workspace.name, "slug": workspace.slug},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(workspace)
    db.refresh(user)
    return _serialize_workspace(
        db, workspace=workspace, role=WorkspaceRole.OWNER, user=user
    )


def get_workspace_detail(
    db: Session,
    *,
    workspace: Workspace,
    role: WorkspaceRole,
    user: User,
) -> WorkspaceOut:
    return _serialize_workspace(db, workspace=workspace, role=role, user=user)


def update_workspace(
    db: Session,
    *,
    workspace: Workspace,
    role: WorkspaceRole,
    user: User,
    payload: WorkspaceUpdate,
    ip_address: str | None = None,
) -> WorkspaceOut:
    """Update workspace metadata or archive state."""
    changes: dict[str, object] = {}
    if payload.name is not None and payload.name != workspace.name:
        changes["name"] = {"from": workspace.name, "to": payload.name}
        workspace.name = payload.name
    if payload.description is not None:
        cleaned_desc = payload.description.strip() or None
        if cleaned_desc != workspace.description:
            changes["description_updated"] = True
            workspace.description = cleaned_desc
    if payload.is_archived is not None and payload.is_archived != workspace.is_archived:
        if payload.is_archived and role != WorkspaceRole.OWNER:
            raise AppError(
                "Only workspace owners may archive a workspace.",
                code="owner_required",
                status_code=403,
            )
        workspace.is_archived = payload.is_archived
        workspace.archived_at = datetime.now(UTC) if payload.is_archived else None
        changes["is_archived"] = payload.is_archived

    if changes:
        record_audit_event(
            db,
            action="workspace.archived" if changes.get("is_archived") else "workspace.updated",
            resource_type="workspace",
            resource_id=str(workspace.id),
            outcome="success",
            workspace_id=workspace.id,
            actor_user_id=user.id,
            actor_email=user.email,
            metadata=changes,
            ip_address=ip_address,
        )
    db.commit()
    db.refresh(workspace)
    return _serialize_workspace(db, workspace=workspace, role=role, user=user)


def delete_or_archive_workspace(
    db: Session,
    *,
    workspace: Workspace,
    user: User,
    permanent: bool = False,
    ip_address: str | None = None,
) -> None:
    """Archive or permanently delete a workspace with last-active-workspace safeguards."""
    active_count = (
        db.scalar(
            select(func.count())
            .select_from(Workspace)
            .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
            .where(
                WorkspaceMembership.user_id == user.id,
                Workspace.is_archived.is_(False),
            )
        )
        or 0
    )

    if not permanent:
        if not workspace.is_archived and active_count <= 1:
            raise AppError(
                "Cannot archive your only active workspace. Create another workspace first.",
                code="last_active_workspace",
                status_code=409,
            )
        workspace.is_archived = True
        workspace.archived_at = datetime.now(UTC)
        _reassign_default_workspace_if_needed(db, archived_ws_id=workspace.id)
        record_audit_event(
            db,
            action="workspace.archived",
            resource_type="workspace",
            resource_id=str(workspace.id),
            outcome="success",
            workspace_id=workspace.id,
            actor_user_id=user.id,
            actor_email=user.email,
            metadata={"name": workspace.name},
            ip_address=ip_address,
        )
        db.commit()
        return

    if not workspace.is_archived:
        raise AppError(
            "Workspace must be archived before permanent deletion.",
            code="workspace_must_be_archived",
            status_code=409,
        )

    ws_id_str = str(workspace.id)
    ws_name = workspace.name
    _reassign_default_workspace_if_needed(db, archived_ws_id=workspace.id)
    record_audit_event(
        db,
        action="workspace.deleted",
        resource_type="workspace",
        resource_id=ws_id_str,
        outcome="success",
        workspace_id=None,
        actor_user_id=user.id,
        actor_email=user.email,
        metadata={"deleted_workspace_id": ws_id_str, "name": ws_name},
        ip_address=ip_address,
    )
    # Purge tenant IntelSyncRun history explicitly so ON DELETE SET NULL cannot orphan it
    db.execute(delete(IntelSyncRun).where(IntelSyncRun.workspace_id == workspace.id))
    db.delete(workspace)
    db.commit()


def _reassign_default_workspace_if_needed(db: Session, *, archived_ws_id: uuid.UUID) -> None:
    affected_users = db.scalars(
        select(User).where(User.default_workspace_id == archived_ws_id)
    ).all()
    for affected in affected_users:
        replacement = db.scalar(
            select(Workspace.id)
            .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
            .where(
                WorkspaceMembership.user_id == affected.id,
                Workspace.id != archived_ws_id,
                Workspace.is_archived.is_(False),
            )
            .order_by(WorkspaceMembership.created_at.asc())
        )
        affected.default_workspace_id = replacement


def list_members(db: Session, *, workspace_id: uuid.UUID) -> list[MemberOut]:
    rows = db.execute(
        select(WorkspaceMembership, User)
        .join(User, User.id == WorkspaceMembership.user_id)
        .where(WorkspaceMembership.workspace_id == workspace_id)
        .order_by(WorkspaceMembership.created_at.asc())
    ).all()
    return [
        MemberOut(
            id=membership.id,
            workspace_id=membership.workspace_id,
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=WorkspaceRole(membership.role),
            created_at=membership.created_at,
            updated_at=membership.updated_at,
        )
        for membership, user in rows
    ]


def add_member(
    db: Session,
    *,
    workspace: Workspace,
    actor: User,
    actor_role: WorkspaceRole,
    payload: MemberAddRequest,
    ip_address: str | None = None,
) -> MemberOut:
    """Add an existing registered user to a workspace with RBAC checks."""
    if not can_manage_target_role(actor_role, payload.role):
        raise AppError(
            "Only workspace owners can assign the Owner role.",
            code="role_assignment_forbidden",
            status_code=403,
        )

    target_user = db.scalar(
        select(User).where(User.email == payload.email, User.is_active.is_(True))
    )
    if target_user is None:
        raise AppError(
            "No active user account found for that email address.",
            code="user_not_found",
            status_code=404,
        )

    existing = db.scalar(
        select(WorkspaceMembership).where(
            WorkspaceMembership.workspace_id == workspace.id,
            WorkspaceMembership.user_id == target_user.id,
        )
    )
    if existing is not None:
        raise AppError(
            "User is already a member of this workspace.",
            code="member_already_exists",
            status_code=409,
        )

    membership = WorkspaceMembership(
        workspace_id=workspace.id,
        user_id=target_user.id,
        role=payload.role.value,
    )
    db.add(membership)
    db.flush()

    if target_user.default_workspace_id is None:
        target_user.default_workspace_id = workspace.id

    record_audit_event(
        db,
        action="member.added",
        resource_type="membership",
        resource_id=str(membership.id),
        outcome="success",
        workspace_id=workspace.id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "target_user_id": str(target_user.id),
            "target_email": target_user.email,
            "role": payload.role.value,
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(membership)

    return MemberOut(
        id=membership.id,
        workspace_id=membership.workspace_id,
        user_id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        role=WorkspaceRole(membership.role),
        created_at=membership.created_at,
        updated_at=membership.updated_at,
    )


def _count_workspace_owners(db: Session, workspace_id: uuid.UUID) -> int:
    count = db.scalar(
        select(func.count())
        .select_from(WorkspaceMembership)
        .where(
            WorkspaceMembership.workspace_id == workspace_id,
            WorkspaceMembership.role == WorkspaceRole.OWNER.value,
        )
    )
    return int(count or 0)


def update_member_role(
    db: Session,
    *,
    workspace: Workspace,
    member_id: uuid.UUID,
    actor: User,
    actor_role: WorkspaceRole,
    payload: MemberUpdateRoleRequest,
    ip_address: str | None = None,
) -> MemberOut:
    """Update a workspace member's role with hierarchy and last-owner safeguards."""
    row = db.execute(
        select(WorkspaceMembership, User)
        .join(User, User.id == WorkspaceMembership.user_id)
        .where(
            WorkspaceMembership.id == member_id,
            WorkspaceMembership.workspace_id == workspace.id,
        )
    ).first()
    if row is None:
        raise AppError("Workspace member not found.", code="member_not_found", status_code=404)

    membership, target_user = row
    current_role = WorkspaceRole(membership.role)

    if not can_manage_target_role(actor_role, current_role) or not can_manage_target_role(
        actor_role, payload.role
    ):
        raise AppError(
            "You do not have permission to modify or assign this role.",
            code="role_assignment_forbidden",
            status_code=403,
        )

    if current_role == WorkspaceRole.OWNER and payload.role != WorkspaceRole.OWNER:
        if _count_workspace_owners(db, workspace.id) <= 1:
            raise AppError(
                "Cannot demote the last workspace owner.",
                code="last_owner_protection",
                status_code=409,
            )

    membership.role = payload.role.value
    record_audit_event(
        db,
        action="member.role_updated",
        resource_type="membership",
        resource_id=str(membership.id),
        outcome="success",
        workspace_id=workspace.id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "target_user_id": str(target_user.id),
            "target_email": target_user.email,
            "previous_role": current_role.value,
            "new_role": payload.role.value,
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(membership)

    return MemberOut(
        id=membership.id,
        workspace_id=membership.workspace_id,
        user_id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        role=WorkspaceRole(membership.role),
        created_at=membership.created_at,
        updated_at=membership.updated_at,
    )


def remove_member(
    db: Session,
    *,
    workspace: Workspace,
    member_id: uuid.UUID,
    actor: User,
    actor_role: WorkspaceRole,
    ip_address: str | None = None,
) -> None:
    """Remove a member from a workspace while protecting the last owner."""
    row = db.execute(
        select(WorkspaceMembership, User)
        .join(User, User.id == WorkspaceMembership.user_id)
        .where(
            WorkspaceMembership.id == member_id,
            WorkspaceMembership.workspace_id == workspace.id,
        )
    ).first()
    if row is None:
        raise AppError("Workspace member not found.", code="member_not_found", status_code=404)

    membership, target_user = row
    target_role = WorkspaceRole(membership.role)

    if not can_manage_target_role(actor_role, target_role):
        raise AppError(
            "Only workspace owners can remove another owner.",
            code="role_assignment_forbidden",
            status_code=403,
        )

    if target_role == WorkspaceRole.OWNER and _count_workspace_owners(db, workspace.id) <= 1:
        raise AppError(
            "Cannot remove the last workspace owner.",
            code="last_owner_protection",
            status_code=409,
        )

    if target_user.default_workspace_id == workspace.id:
        replacement = db.scalar(
            select(Workspace.id)
            .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
            .where(
                WorkspaceMembership.user_id == target_user.id,
                Workspace.id != workspace.id,
                Workspace.is_archived.is_(False),
            )
            .order_by(WorkspaceMembership.created_at.asc())
        )
        target_user.default_workspace_id = replacement

    record_audit_event(
        db,
        action="member.removed",
        resource_type="membership",
        resource_id=str(membership.id),
        outcome="success",
        workspace_id=workspace.id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "target_user_id": str(target_user.id),
            "target_email": target_user.email,
            "removed_role": target_role.value,
        },
        ip_address=ip_address,
    )
    db.delete(membership)
    db.commit()

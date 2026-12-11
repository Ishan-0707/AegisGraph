"""Workspace-scoped asset inventory CRUD, filtering, and duplicate prevention."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import AppError
from app.modules.assets.models import ASSET_CRITICALITIES, ASSET_ENVIRONMENTS, ASSET_TYPES, Asset
from app.modules.assets.schemas import (
    AssetCreate,
    AssetListResponse,
    AssetOut,
    AssetSummary,
    AssetUpdate,
)
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User


def _check_asset_duplicates(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    name: str,
    hostname: str | None,
    exclude_asset_id: uuid.UUID | None = None,
) -> None:
    name_stmt = select(Asset.id).where(
        Asset.workspace_id == workspace_id,
        Asset.is_archived.is_(False),
        func.lower(Asset.name) == name.lower(),
    )
    if exclude_asset_id is not None:
        name_stmt = name_stmt.where(Asset.id != exclude_asset_id)
    if db.scalar(name_stmt) is not None:
        raise AppError(
            "An active asset with this name already exists in the workspace.",
            code="duplicate_asset_name",
            status_code=409,
        )

    if hostname:
        host_stmt = select(Asset.id).where(
            Asset.workspace_id == workspace_id,
            Asset.is_archived.is_(False),
            Asset.hostname.is_not(None),
            func.lower(Asset.hostname) == hostname.lower(),
        )
        if exclude_asset_id is not None:
            host_stmt = host_stmt.where(Asset.id != exclude_asset_id)
        if db.scalar(host_stmt) is not None:
            raise AppError(
                "An active asset with this hostname or identifier already exists in the workspace.",
                code="duplicate_asset_hostname",
                status_code=409,
            )


def get_workspace_asset_summary(db: Session, *, workspace_id: uuid.UUID) -> AssetSummary:
    """Compute workspace-specific counts by category, criticality, and environment."""
    total_active = (
        db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        )
        or 0
    )
    total_archived = (
        db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(True))
        )
        or 0
    )

    by_category = {cat: 0 for cat in ASSET_TYPES}
    for cat, cnt in db.execute(
        select(Asset.asset_type, func.count())
        .where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        .group_by(Asset.asset_type)
    ).all():
        by_category[str(cat)] = int(cnt)

    by_criticality = {crit: 0 for crit in ASSET_CRITICALITIES}
    for crit, cnt in db.execute(
        select(Asset.criticality, func.count())
        .where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        .group_by(Asset.criticality)
    ).all():
        by_criticality[str(crit)] = int(cnt)

    by_environment = {env: 0 for env in ASSET_ENVIRONMENTS}
    for env, cnt in db.execute(
        select(Asset.environment, func.count())
        .where(Asset.workspace_id == workspace_id, Asset.is_archived.is_(False))
        .group_by(Asset.environment)
    ).all():
        by_environment[str(env)] = int(cnt)

    return AssetSummary(
        workspace_id=workspace_id,
        total_active=int(total_active),
        total_archived=int(total_archived),
        by_category=by_category,
        by_criticality=by_criticality,
        by_environment=by_environment,
    )


def list_assets(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    q: str | None = None,
    asset_type: str | None = None,
    environment: str | None = None,
    criticality: str | None = None,
    include_archived: bool = False,
    page: int = 1,
    page_size: int = 20,
) -> AssetListResponse:
    """List workspace assets with search, facet filtering, and pagination."""
    filters = [Asset.workspace_id == workspace_id]
    if not include_archived:
        filters.append(Asset.is_archived.is_(False))
    if asset_type:
        filters.append(Asset.asset_type == asset_type)
    if environment:
        filters.append(Asset.environment == environment)
    if criticality:
        filters.append(Asset.criticality == criticality)
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        filters.append(
            or_(
                Asset.name.ilike(pattern),
                Asset.hostname.ilike(pattern),
                Asset.ip_address.ilike(pattern),
                Asset.business_owner.ilike(pattern),
                Asset.description.ilike(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(Asset).where(*filters)) or 0
    rows = db.scalars(
        select(Asset)
        .where(*filters)
        .order_by(Asset.updated_at.desc(), Asset.name.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return AssetListResponse(
        items=[AssetOut.model_validate(row) for row in rows],
        total=int(total),
        page=page,
        page_size=page_size,
        summary=get_workspace_asset_summary(db, workspace_id=workspace_id),
    )


def create_asset(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    payload: AssetCreate,
    ip_address: str | None = None,
) -> AssetOut:
    """Register a manual asset inside a workspace."""
    _check_asset_duplicates(
        db,
        workspace_id=workspace_id,
        name=payload.name,
        hostname=payload.hostname,
    )

    asset = Asset(
        workspace_id=workspace_id,
        name=payload.name,
        asset_type=payload.asset_type,
        description=payload.description,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        operating_system=payload.operating_system,
        environment=payload.environment,
        criticality=payload.criticality,
        business_owner=payload.business_owner,
        tags=payload.tags,
        created_by=actor.id,
    )
    db.add(asset)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            "An active asset with the same name or hostname already exists in this workspace.",
            code="duplicate_asset",
            status_code=409,
        ) from exc

    record_audit_event(
        db,
        action="asset.created",
        resource_type="asset",
        resource_id=str(asset.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={
            "name": asset.name,
            "asset_type": asset.asset_type,
            "environment": asset.environment,
            "criticality": asset.criticality,
        },
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(asset)
    return AssetOut.model_validate(asset)


def get_asset_or_404(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    asset_id: uuid.UUID,
) -> Asset:
    """Fetch a workspace asset or raise 404 without leaking cross-tenant existence."""
    asset = db.scalar(
        select(Asset).where(Asset.id == asset_id, Asset.workspace_id == workspace_id)
    )
    if asset is None:
        raise AppError("Asset not found.", code="asset_not_found", status_code=404)
    return asset


def update_asset(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    asset_id: uuid.UUID,
    actor: User,
    payload: AssetUpdate,
    ip_address: str | None = None,
) -> AssetOut:
    """Update a workspace asset and record audit trail."""
    asset = get_asset_or_404(db, workspace_id=workspace_id, asset_id=asset_id)
    updates = payload.model_dump(exclude_unset=True)

    target_name = updates.get("name", asset.name)
    target_hostname = updates.get("hostname", asset.hostname)
    target_archived = updates.get("is_archived", asset.is_archived)

    if not target_archived:
        _check_asset_duplicates(
            db,
            workspace_id=workspace_id,
            name=target_name,
            hostname=target_hostname,
            exclude_asset_id=asset.id,
        )

    changed_fields: list[str] = []
    for field, value in updates.items():
        if field == "is_archived":
            if value != asset.is_archived:
                asset.is_archived = bool(value)
                asset.archived_at = datetime.now(UTC) if value else None
                changed_fields.append(field)
        elif getattr(asset, field) != value:
            setattr(asset, field, value)
            changed_fields.append(field)

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            "Updated asset conflicts with an existing active asset in this workspace.",
            code="duplicate_asset",
            status_code=409,
        ) from exc

    if "criticality" in changed_fields or "environment" in changed_fields:
        from app.modules.vuln_intel.service import recalculate_asset_vulnerabilities

        recalculate_asset_vulnerabilities(db, asset=asset)

    if changed_fields:
        record_audit_event(
            db,
            action="asset.archived" if updates.get("is_archived") else "asset.updated",
            resource_type="asset",
            resource_id=str(asset.id),
            outcome="success",
            workspace_id=workspace_id,
            actor_user_id=actor.id,
            actor_email=actor.email,
            metadata={"name": asset.name, "changed_fields": changed_fields},
            ip_address=ip_address,
        )
    db.commit()
    db.refresh(asset)
    return AssetOut.model_validate(asset)


def delete_or_archive_asset(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    asset_id: uuid.UUID,
    actor: User,
    permanent: bool = False,
    ip_address: str | None = None,
) -> None:
    """Archive (default) or permanently delete a workspace asset."""
    asset = get_asset_or_404(db, workspace_id=workspace_id, asset_id=asset_id)
    asset_name = asset.name
    asset_id_str = str(asset.id)

    if not permanent:
        if not asset.is_archived:
            asset.is_archived = True
            asset.archived_at = datetime.now(UTC)
            record_audit_event(
                db,
                action="asset.archived",
                resource_type="asset",
                resource_id=asset_id_str,
                outcome="success",
                workspace_id=workspace_id,
                actor_user_id=actor.id,
                actor_email=actor.email,
                metadata={"name": asset_name},
                ip_address=ip_address,
            )
            db.commit()
        return

    record_audit_event(
        db,
        action="asset.deleted",
        resource_type="asset",
        resource_id=asset_id_str,
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={"name": asset_name, "asset_type": asset.asset_type},
        ip_address=ip_address,
    )
    db.delete(asset)
    db.commit()

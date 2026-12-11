"""Security audit event persistence and query service."""

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging import request_id_ctx
from app.modules.audit.models import AuditLog
from app.modules.audit.schemas import AuditLogListResponse, AuditLogOut

_SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "credential",
    "private_key",
)


def sanitize_audit_metadata(value: Any) -> Any:
    """Recursively redact sensitive keys before persisting audit metadata."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(frag in key_lower for frag in _SENSITIVE_KEY_FRAGMENTS):
                sanitized[str(k)] = "[REDACTED]"
            else:
                sanitized[str(k)] = sanitize_audit_metadata(v)
        return sanitized
    if isinstance(value, list):
        return [sanitize_audit_metadata(item) for item in value]
    return value


def record_audit_event(
    db: Session,
    *,
    action: str,
    resource_type: str,
    outcome: str = "success",
    workspace_id: uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    resource_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
    commit: bool = False,
) -> AuditLog:
    """Create a sanitized audit log entry."""
    req_id = request_id_ctx.get("-")
    entry = AuditLog(
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        metadata_json=sanitize_audit_metadata(metadata or {}),
        request_id=None if req_id == "-" else req_id,
        ip_address=ip_address,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry


def list_workspace_audit_logs(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    action: str | None = None,
    resource_type: str | None = None,
    outcome: str | None = None,
    actor_email: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> AuditLogListResponse:
    """Query paginated audit records scoped strictly to a workspace."""
    filters = [AuditLog.workspace_id == workspace_id]
    if action:
        filters.append(AuditLog.action.ilike(f"%{action.strip()}%"))
    if resource_type:
        filters.append(AuditLog.resource_type == resource_type.strip().lower())
    if outcome:
        filters.append(AuditLog.outcome == outcome.strip().lower())
    if actor_email:
        filters.append(AuditLog.actor_email.ilike(f"%{actor_email.strip()}%"))

    total = db.scalar(select(func.count()).select_from(AuditLog).where(*filters)) or 0
    rows = db.scalars(
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return AuditLogListResponse(
        items=[AuditLogOut.model_validate(row) for row in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )

"""Authentication, token lifecycle, and user profile service."""

import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import RefreshToken, User
from app.modules.auth.rbac import WorkspaceRole
from app.modules.auth.schemas import AuthSessionResponse, RegisterRequest, UserProfile
from app.modules.auth.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.modules.workspaces.models import Workspace, WorkspaceMembership


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "workspace"
    suffix = uuid.uuid4().hex[:6]
    return f"{base[:64]}-{suffix}"


def _issue_session_tokens(
    db: Session,
    *,
    user: User,
    settings: Settings,
    include_refresh_in_body: bool = False,
) -> tuple[AuthSessionResponse, str]:
    access_token, expires_in = create_access_token(
        user_id=user.id, email=user.email, settings=settings
    )
    raw_refresh, refresh_expires_at = create_refresh_token(user_id=user.id, settings=settings)

    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_token(raw_refresh),
            expires_at=refresh_expires_at,
        )
    )
    db.flush()

    response = AuthSessionResponse(
        access_token=access_token,
        expires_in=expires_in,
        refresh_token=raw_refresh if include_refresh_in_body else None,
        user=UserProfile.model_validate(user),
    )
    return response, raw_refresh


def register_user(
    db: Session,
    *,
    payload: RegisterRequest,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[AuthSessionResponse, str]:
    """Register a new user, provision a default workspace, and issue JWT session."""
    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        record_audit_event(
            db,
            action="auth.register.failed",
            resource_type="auth",
            outcome="failure",
            actor_email=payload.email,
            metadata={"reason": "email_already_registered"},
            ip_address=ip_address,
            commit=True,
        )
        raise AppError(
            "An account with this email already exists.",
            code="email_already_exists",
            status_code=409,
        )

    user = User(
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        is_active=True,
    )
    db.add(user)
    db.flush()

    ws_name = payload.workspace_name or f"{payload.full_name.split()[0]}'s Workspace"
    workspace = Workspace(
        name=ws_name[:120],
        slug=_slugify(ws_name),
        description="Default security workspace provisioned on registration.",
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
    user.default_workspace_id = workspace.id

    session_resp, raw_refresh = _issue_session_tokens(db, user=user, settings=settings)

    record_audit_event(
        db,
        action="auth.register.success",
        resource_type="auth",
        resource_id=str(user.id),
        outcome="success",
        workspace_id=workspace.id,
        actor_user_id=user.id,
        actor_email=user.email,
        metadata={"default_workspace_id": str(workspace.id)},
        ip_address=ip_address,
    )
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
    db.refresh(user)
    session_resp.user = UserProfile.model_validate(user)
    return session_resp, raw_refresh


def login_user(
    db: Session,
    *,
    email: str,
    password: str,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[AuthSessionResponse, str]:
    """Authenticate a user via email/password and issue access + rotated refresh tokens."""
    user = db.scalar(select(User).where(User.email == email))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        record_audit_event(
            db,
            action="auth.login.failed",
            resource_type="auth",
            outcome="failure",
            actor_user_id=user.id if user else None,
            actor_email=email,
            metadata={"reason": "invalid_credentials_or_inactive"},
            ip_address=ip_address,
            commit=True,
        )
        raise AppError(
            "Invalid email or password.",
            code="invalid_credentials",
            status_code=401,
        )

    # Ensure default_workspace_id remains valid if previously unset or archived
    if user.default_workspace_id is None:
        fallback_ws_id = db.scalar(
            select(Workspace.id)
            .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
            .where(
                WorkspaceMembership.user_id == user.id,
                Workspace.is_archived.is_(False),
            )
            .order_by(WorkspaceMembership.created_at.asc())
        )
        user.default_workspace_id = fallback_ws_id

    session_resp, raw_refresh = _issue_session_tokens(db, user=user, settings=settings)

    record_audit_event(
        db,
        action="auth.login.success",
        resource_type="auth",
        resource_id=str(user.id),
        outcome="success",
        workspace_id=user.default_workspace_id,
        actor_user_id=user.id,
        actor_email=user.email,
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(user)
    session_resp.user = UserProfile.model_validate(user)
    return session_resp, raw_refresh


def refresh_session(
    db: Session,
    *,
    raw_refresh_token: str | None,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[AuthSessionResponse, str]:
    """Validate and rotate an active refresh token."""
    if not raw_refresh_token:
        raise AppError(
            "Refresh token is missing.",
            code="refresh_token_missing",
            status_code=401,
        )

    payload = decode_token(
        raw_refresh_token,
        expected_type="refresh",
        settings=settings,
    )
    token_record = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_refresh_token))
    )
    now = datetime.now(UTC)

    if token_record is None:
        raise AppError(
            "Refresh session was not recognized.",
            code="refresh_token_invalid",
            status_code=401,
        )

    if token_record.revoked_at is not None:
        # Refresh token reuse detected -> revoke all active tokens for safety
        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.user_id == token_record.user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        record_audit_event(
            db,
            action="auth.refresh.reuse_detected",
            resource_type="auth",
            resource_id=str(token_record.user_id),
            outcome="denied",
            actor_user_id=token_record.user_id,
            ip_address=ip_address,
            commit=True,
        )
        raise AppError(
            "Refresh token has already been revoked.",
            code="refresh_token_revoked",
            status_code=401,
        )

    if token_record.expires_at <= now:
        raise AppError(
            "Refresh session has expired.",
            code="refresh_token_expired",
            status_code=401,
        )

    user_id = uuid.UUID(str(payload["sub"]))
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise AppError(
            "User account is unavailable.",
            code="user_inactive_or_missing",
            status_code=401,
        )

    token_record.revoked_at = now
    session_resp, new_raw_refresh = _issue_session_tokens(db, user=user, settings=settings)

    record_audit_event(
        db,
        action="auth.refresh",
        resource_type="auth",
        resource_id=str(user.id),
        outcome="success",
        workspace_id=user.default_workspace_id,
        actor_user_id=user.id,
        actor_email=user.email,
        ip_address=ip_address,
    )
    db.commit()
    return session_resp, new_raw_refresh


def logout_session(
    db: Session,
    *,
    raw_refresh_token: str | None,
    current_user: User | None,
    ip_address: str | None = None,
) -> None:
    """Revoke the provided refresh token if present and record logout audit event."""
    now = datetime.now(UTC)
    actor_user_id = current_user.id if current_user else None
    actor_email = current_user.email if current_user else None

    if raw_refresh_token:
        token_record = db.scalar(
            select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_refresh_token))
        )
        if token_record is not None and token_record.revoked_at is None:
            token_record.revoked_at = now
            actor_user_id = actor_user_id or token_record.user_id

    if actor_user_id is not None:
        record_audit_event(
            db,
            action="auth.logout",
            resource_type="auth",
            resource_id=str(actor_user_id),
            outcome="success",
            workspace_id=current_user.default_workspace_id if current_user else None,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            ip_address=ip_address,
        )
    db.commit()


def update_default_workspace(
    db: Session,
    *,
    user: User,
    workspace_id: uuid.UUID,
    ip_address: str | None = None,
) -> UserProfile:
    """Set the authenticated user's default workspace after verifying membership."""
    row = db.execute(
        select(Workspace)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .where(
            Workspace.id == workspace_id,
            WorkspaceMembership.user_id == user.id,
            Workspace.is_archived.is_(False),
        )
    ).first()

    if row is None:
        raise AppError(
            "Workspace not found or unavailable.",
            code="workspace_not_found",
            status_code=404,
        )

    user.default_workspace_id = workspace_id
    record_audit_event(
        db,
        action="auth.default_workspace_updated",
        resource_type="workspace",
        resource_id=str(workspace_id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=user.id,
        actor_email=user.email,
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(user)
    return UserProfile.model_validate(user)


def dev_auto_login_user(
    db: Session,
    *,
    settings: Settings,
    ip_address: str | None = None,
) -> tuple[AuthSessionResponse, str]:
    """Issue a real JWT + refresh-cookie session for the demo user in local development only.

    Strictly forbidden unless APP_ENV == 'development' and DEV_AUTO_LOGIN_ENABLED is true.
    """
    from app.modules.auth.demo_seed import is_dev_auto_login_active, seed_demo_environment

    if not is_dev_auto_login_active(settings):
        raise AppError(
            "Development automatic sign-in is disabled.",
            code="dev_auto_login_disabled",
            status_code=404,
        )

    seeded = seed_demo_environment(db, settings=settings)
    if seeded is None:
        raise AppError(
            "Demo environment unavailable.",
            code="dev_auto_login_unavailable",
            status_code=404,
        )

    user, demo_ws = seeded
    if not user.is_active:
        raise AppError(
            "Demo account is disabled.",
            code="user_inactive_or_missing",
            status_code=401,
        )

    session_resp, raw_refresh = _issue_session_tokens(db, user=user, settings=settings)
    record_audit_event(
        db,
        action="auth.dev_auto_login.success",
        resource_type="auth",
        resource_id=str(user.id),
        outcome="success",
        workspace_id=demo_ws.id,
        actor_user_id=user.id,
        actor_email=user.email,
        metadata={"mode": "dev_auto_login"},
        ip_address=ip_address,
    )
    db.commit()
    return session_resp, raw_refresh

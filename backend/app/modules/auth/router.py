"""Authentication and current-user profile HTTP routes."""

import uuid

from fastapi import APIRouter, Body, Depends, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import get_db
from app.core.rate_limit import enforce_rate_limit
from app.modules.auth.dependencies import (
    bearer_scheme,
    get_client_ip,
    get_current_user,
)
from app.modules.auth.models import User
from app.modules.auth.schemas import (
    AuthSessionResponse,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    SetDefaultWorkspaceRequest,
    UserProfile,
)
from app.modules.auth.security import decode_token
from app.modules.auth.service import (
    dev_auto_login_user,
    login_user,
    logout_session,
    refresh_session,
    register_user,
    update_default_workspace,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _set_refresh_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.refresh_token_expire_days * 24 * 3600,
        path=f"{settings.api_v1_prefix}/auth",
    )


def _clear_refresh_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.refresh_cookie_name,
        path=f"{settings.api_v1_prefix}/auth",
        httponly=True,
        samesite=settings.cookie_samesite,
        secure=settings.cookie_secure,
    )


@router.post(
    "/register",
    response_model=AuthSessionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account and provision default workspace",
)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    settings: Settings = request.app.state.settings
    client_ip = get_client_ip(request)
    enforce_rate_limit(
        settings,
        bucket="auth_register",
        subject=client_ip or "unknown",
        limit=settings.auth_rate_limit_per_minute,
        message="Too many registration attempts. Please retry shortly.",
    )
    session_resp, raw_refresh = register_user(
        db,
        payload=payload,
        settings=settings,
        ip_address=client_ip,
    )
    _set_refresh_cookie(response, raw_refresh, settings)
    return session_resp


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    summary="Authenticate with email and password",
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    settings: Settings = request.app.state.settings
    client_ip = get_client_ip(request)
    enforce_rate_limit(
        settings,
        bucket="auth_login",
        subject=client_ip or "unknown",
        limit=settings.auth_rate_limit_per_minute,
        message="Too many authentication attempts. Please retry shortly.",
    )
    session_resp, raw_refresh = login_user(
        db,
        email=payload.email,
        password=payload.password,
        settings=settings,
        ip_address=client_ip,
    )
    _set_refresh_cookie(response, raw_refresh, settings)
    return session_resp


@router.post(
    "/dev-auto-login",
    response_model=AuthSessionResponse,
    summary="Development-only automatic sign-in for the local demo account",
)
def dev_auto_login(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    settings: Settings = request.app.state.settings
    session_resp, raw_refresh = dev_auto_login_user(
        db,
        settings=settings,
        ip_address=get_client_ip(request),
    )
    _set_refresh_cookie(response, raw_refresh, settings)
    return session_resp


@router.post(
    "/refresh",
    response_model=AuthSessionResponse,
    summary="Rotate refresh token cookie and obtain a fresh access token",
)
def refresh(
    request: Request,
    response: Response,
    payload: RefreshRequest | None = Body(default=None),
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    settings: Settings = request.app.state.settings
    client_ip = get_client_ip(request)
    enforce_rate_limit(
        settings,
        bucket="auth_refresh",
        subject=client_ip or "unknown",
        limit=settings.auth_rate_limit_per_minute * 2,
        message="Too many token refresh attempts. Please retry shortly.",
    )
    raw_refresh = (
        payload.refresh_token if payload and payload.refresh_token else None
    ) or request.cookies.get(settings.refresh_cookie_name)
    session_resp, new_raw_refresh = refresh_session(
        db,
        raw_refresh_token=raw_refresh,
        settings=settings,
        ip_address=client_ip,
    )
    _set_refresh_cookie(response, new_raw_refresh, settings)
    return session_resp


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke refresh session and clear authentication cookie",
)
def logout(
    request: Request,
    response: Response,
    payload: RefreshRequest | None = Body(default=None),
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Response:
    settings: Settings = request.app.state.settings
    current_user: User | None = None
    if credentials and credentials.scheme.lower() == "bearer":
        try:
            decoded = decode_token(
                credentials.credentials,
                expected_type="access",
                settings=settings,
            )
            current_user = db.get(User, uuid.UUID(str(decoded["sub"])))
        except Exception:  # noqa: BLE001
            current_user = None

    raw_refresh = (
        payload.refresh_token if payload and payload.refresh_token else None
    ) or request.cookies.get(settings.refresh_cookie_name)
    logout_session(
        db,
        raw_refresh_token=raw_refresh,
        current_user=current_user,
        ip_address=get_client_ip(request),
    )
    _clear_refresh_cookie(response, settings)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get(
    "/me",
    response_model=UserProfile,
    summary="Retrieve the authenticated user's profile",
)
def get_me(user: User = Depends(get_current_user)) -> UserProfile:
    return UserProfile.model_validate(user)


@router.patch(
    "/me/default-workspace",
    response_model=UserProfile,
    summary="Set the authenticated user's default workspace",
)
def set_default_workspace(
    payload: SetDefaultWorkspaceRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserProfile:
    return update_default_workspace(
        db,
        user=user,
        workspace_id=payload.workspace_id,
        ip_address=get_client_ip(request),
    )

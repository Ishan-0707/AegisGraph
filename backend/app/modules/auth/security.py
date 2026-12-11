"""Password hashing (Argon2id), password policy, and JWT token utilities."""

import hashlib
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core.config import Settings
from app.core.exceptions import AppError

_password_hasher = PasswordHasher()

_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_OR_SYMBOL_RE = re.compile(r"[\d\W_]")


def validate_password_policy(password: str) -> str:
    """Enforce baseline password complexity requirements."""
    if len(password) < 10:
        raise AppError(
            "Password must be at least 10 characters long.",
            code="weak_password",
            status_code=422,
        )
    if len(password) > 128:
        raise AppError(
            "Password must not exceed 128 characters.",
            code="weak_password",
            status_code=422,
        )
    if not _UPPER_RE.search(password) or not _LOWER_RE.search(password):
        raise AppError(
            "Password must include both uppercase and lowercase characters.",
            code="weak_password",
            status_code=422,
        )
    if not _DIGIT_OR_SYMBOL_RE.search(password):
        raise AppError(
            "Password must include at least one digit or special character.",
            code="weak_password",
            status_code=422,
        )
    return password


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except VerifyMismatchError:
        return False
    except Exception:  # noqa: BLE001
        return False


def hash_token(raw_token: str) -> str:
    """Compute a deterministic SHA-256 hex digest for refresh token storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_access_token(
    *,
    user_id: uuid.UUID,
    email: str,
    settings: Settings,
) -> tuple[str, int]:
    """Create a short-lived signed JWT access token and return (token, expires_in_sec)."""
    now = datetime.now(UTC)
    expires_delta = timedelta(minutes=settings.access_token_expire_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, int(expires_delta.total_seconds())


def create_refresh_token(
    *,
    user_id: uuid.UUID,
    settings: Settings,
) -> tuple[str, datetime]:
    """Create a signed JWT refresh token and return (raw_token, expires_at)."""
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=settings.refresh_token_expire_days)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "type": "refresh",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, expires_at


def decode_token(
    token: str,
    *,
    expected_type: Literal["access", "refresh"],
    settings: Settings,
) -> dict[str, Any]:
    """Decode and validate a JWT access or refresh token."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "type", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AppError(
            "Authentication token has expired.",
            code="token_expired",
            status_code=401,
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise AppError(
            "Invalid authentication token.",
            code="invalid_token",
            status_code=401,
        ) from exc

    if payload.get("type") != expected_type:
        raise AppError(
            "Invalid token type for requested operation.",
            code="invalid_token_type",
            status_code=401,
        )
    return payload

"""Unit tests for password hashing, password policy, JWT lifecycle, and secret settings."""

import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.auth.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    validate_password_policy,
    verify_password,
)


def test_argon2_password_hashing_and_verification() -> None:
    raw = "StrongPass#2026"
    hashed = hash_password(raw)
    assert hashed != raw
    assert hashed.startswith("$argon2")
    assert verify_password(raw, hashed) is True
    assert verify_password("WrongPass#2026", hashed) is False


@pytest.mark.parametrize(
    "weak_password",
    [
        "Short1!",
        "alllowercase123!",
        "ALLUPPERCASE123!",
        "NoDigitsOrSymbols",
    ],
)
def test_password_policy_rejects_weak_passwords(weak_password: str) -> None:
    with pytest.raises(AppError) as exc_info:
        validate_password_policy(weak_password)
    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "weak_password"


def test_jwt_access_and_refresh_validation() -> None:
    settings = Settings(app_env="test")
    uid = uuid.uuid4()
    access, expires_in = create_access_token(
        user_id=uid, email="sec@aegis.local", settings=settings
    )
    assert expires_in == settings.access_token_expire_minutes * 60

    decoded_access = decode_token(access, expected_type="access", settings=settings)
    assert decoded_access["sub"] == str(uid)

    with pytest.raises(AppError) as type_err:
        decode_token(access, expected_type="refresh", settings=settings)
    assert type_err.value.code == "invalid_token_type"

    refresh, _ = create_refresh_token(user_id=uid, settings=settings)
    decoded_refresh = decode_token(refresh, expected_type="refresh", settings=settings)
    assert decoded_refresh["sub"] == str(uid)


def test_expired_jwt_is_rejected() -> None:
    settings = Settings(app_env="test")
    now = datetime.now(UTC) - timedelta(hours=1)
    expired_token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "type": "access",
            "jti": str(uuid.uuid4()),
            "iat": int((now - timedelta(minutes=10)).timestamp()),
            "exp": int(now.timestamp()),
        },
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
    with pytest.raises(AppError) as exc_info:
        decode_token(expired_token, expected_type="access", settings=settings)
    assert exc_info.value.status_code == 401
    assert exc_info.value.code == "token_expired"


def test_production_rejects_default_jwt_secret() -> None:
    with pytest.raises(ValidationError):
        Settings(app_env="production")

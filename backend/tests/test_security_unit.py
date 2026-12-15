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


def test_trusted_proxy_ip_extraction_and_rate_limiter(monkeypatch) -> None:
    from types import SimpleNamespace

    from app.core.rate_limit import enforce_rate_limit
    from app.modules.auth.dependencies import get_client_ip

    untrusted_req = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.10"),
        headers={"X-Forwarded-For": "10.0.0.1, 203.0.113.5"},
        app=SimpleNamespace(state=SimpleNamespace(settings=Settings(app_env="test"))),
    )
    assert get_client_ip(untrusted_req) == "198.51.100.10"

    trusted_req = SimpleNamespace(
        client=SimpleNamespace(host="10.0.0.5"),
        headers={"X-Forwarded-For": "127.0.0.1, 203.0.113.99, 10.0.0.9"},
        app=SimpleNamespace(
            state=SimpleNamespace(
                settings=Settings(app_env="test", trusted_proxy_ips=["10.0.0.0/24"])
            )
        ),
    )
    assert get_client_ip(trusted_req) == "203.0.113.99"

    monkeypatch.setattr(
        "app.core.rate_limit.check_rate_limit",
        lambda *_args, **_kwargs: False,
    )
    with pytest.raises(AppError) as rl_err:
        enforce_rate_limit(
            Settings(app_env="test"),
            bucket="auth_login",
            subject="203.0.113.99",
            limit=5,
        )
    assert rl_err.value.status_code == 429
    assert rl_err.value.code == "rate_limit_exceeded"


def test_rate_limiter_fails_closed_in_prod_on_redis_outage_and_open_in_dev(
    monkeypatch,
) -> None:
    import redis
    from fastapi.testclient import TestClient

    from app.core.rate_limit import check_rate_limit, enforce_rate_limit
    from app.main import create_app

    class _FailingRedis:
        def incr(self, _key: str) -> int:
            raise redis.TimeoutError("timed out")

        def expire(self, _key: str, _ttl: int) -> None:
            return None

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        "app.core.rate_limit.redis.Redis.from_url",
        lambda *_args, **_kwargs: _FailingRedis(),
    )

    dev_settings = Settings(app_env="development")
    assert (
        check_rate_limit(dev_settings, bucket="auth_login", subject="1.2.3.4", limit=5) is True
    )

    prod_settings = Settings(
        app_env="production",
        jwt_secret_key="prod-super-strong-jwt-secret-key-min-32-chars",
        database_url="postgresql+psycopg://aegis_prod:StrongProdDbPass#2026@db.internal:5432/aegis",
        cookie_secure=True,
        cors_origins=["https://app.aegisgraph.example"],
        allowed_repo_hosts=["github.com"],
        trusted_hosts=["api.aegisgraph.example"],
    )
    with pytest.raises(AppError) as fail_closed_err:
        enforce_rate_limit(prod_settings, bucket="auth_login", subject="1.2.3.4", limit=5)
    assert fail_closed_err.value.status_code == 503
    assert fail_closed_err.value.code == "rate_limiter_unavailable"

    monkeypatch.setattr(
        "app.core.rate_limit.redis.Redis.from_url",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            redis.ConnectionError("connection refused")
        ),
    )
    prod_app = create_app(settings_override=prod_settings)
    with TestClient(prod_app) as prod_client:
        res = prod_client.post(
            "/api/v1/auth/login",
            headers={"Host": "api.aegisgraph.example"},
            json={"email": "user@example.com", "password": "SomePassword#2026"},
        )
        assert res.status_code == 503
        assert res.json()["error"]["code"] == "rate_limiter_unavailable"


def test_investigation_ai_summary_requires_analyst_ask_independently_of_rate_limit(
    monkeypatch,
) -> None:
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    from app.core.database import get_db
    from app.main import create_app
    from app.modules.auth.dependencies import WorkspaceContext, get_workspace_context
    from app.modules.auth.rbac import Permission, WorkspaceRole

    rl_called = False

    def _fail_if_rl_called(*_args, **_kwargs) -> bool:
        nonlocal rl_called
        rl_called = True
        return True

    ws_id = uuid.uuid4()
    inv_id = uuid.uuid4()
    user = SimpleNamespace(id=uuid.uuid4(), email="limited-manager@sec.local", is_active=True)
    ws = SimpleNamespace(id=ws_id)
    membership = SimpleNamespace(role=WorkspaceRole.ANALYST.value)

    app = create_app(settings_override=Settings(app_env="test"))
    app.dependency_overrides[get_workspace_context] = lambda: WorkspaceContext(
        user=user,
        workspace=ws,
        membership=membership,
        role=WorkspaceRole.ANALYST,
    )
    app.dependency_overrides[get_db] = lambda: SimpleNamespace(
        add=lambda *_a: None,
        commit=lambda: None,
        flush=lambda: None,
    )

    # Grant INVESTIGATION_MANAGE, deny ANALYST_ASK -> must return 403 before rate limiter
    monkeypatch.setattr(
        "app.modules.auth.dependencies.has_permission",
        lambda _role, perm: perm == Permission.INVESTIGATION_MANAGE,
    )
    monkeypatch.setattr(
        "app.modules.investigations.router.check_analyst_rate_limit",
        _fail_if_rl_called,
    )
    monkeypatch.setattr("app.modules.audit.service.record_audit_event", lambda *_a, **_kw: None)
    monkeypatch.setattr("app.modules.auth.dependencies.record_audit_event", lambda *_a, **_kw: None)

    with TestClient(app) as tc:
        res = tc.post(f"/api/v1/workspaces/{ws_id}/investigations/{inv_id}/ai-summary")
        assert res.status_code == 403
        assert res.json()["error"]["code"] == "insufficient_permissions"
        assert rl_called is False

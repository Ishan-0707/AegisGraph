"""Configuration validation tests."""

import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_settings_defaults_are_valid() -> None:
    settings = Settings()
    assert settings.app_name == "AegisGraph"
    assert settings.api_v1_prefix == "/api/v1"
    assert settings.database_url.startswith("postgresql")
    assert settings.redis_url.startswith("redis://")


def test_settings_rejects_invalid_database_scheme() -> None:
    with pytest.raises(ValidationError):
        Settings(database_url="sqlite:///./invalid.db")


def test_settings_rejects_invalid_redis_scheme() -> None:
    with pytest.raises(ValidationError):
        Settings(redis_url="http://localhost:6379/0")


def test_settings_rejects_invalid_api_prefix() -> None:
    with pytest.raises(ValidationError):
        Settings(api_v1_prefix="api/v1")


def _valid_prod_kwargs(**overrides) -> dict:
    base = {
        "app_env": "production",
        "jwt_secret_key": "prod-super-strong-jwt-secret-key-min-32-chars",
        "database_url": "postgresql+psycopg://aegis_prod:StrongProdDbPass#2026@db.internal:5432/aegis",
        "cookie_secure": True,
        "cors_origins": ["https://app.aegisgraph.example"],
        "allowed_repo_hosts": ["github.com"],
        "trusted_hosts": ["api.aegisgraph.example"],
    }
    base.update(overrides)
    return base


def test_production_config_hardening_validations() -> None:
    prod_ok = Settings(**_valid_prod_kwargs())
    assert prod_ok.should_enable_api_docs is False

    prod_docs_on = Settings(**_valid_prod_kwargs(api_docs_enabled=True))
    assert prod_docs_on.should_enable_api_docs is True

    invalid_cases = [
        {"cookie_secure": False},
        {"database_url": "postgresql+psycopg://aegis:change_me_local_dev_only@db:5432/aegis"},
        {"cors_origins": []},
        {"cors_origins": ["*"]},
        {"cors_origins": ["https://localhost:5173"]},
        {"cors_origins": ["http://app.aegisgraph.example"]},
        {"allowed_repo_hosts": []},
        {"allowed_repo_hosts": ["*"]},
        {"allowed_repo_hosts": ["localhost"]},
        {"allowed_repo_hosts": ["127.0.0.1"]},
        {"trusted_hosts": []},
        {"trusted_hosts": ["*"]},
        {"access_token_expire_minutes": 90},
        {"dev_auto_login_enabled": True},
        {"demo_seed_enabled": True},
        {"jwt_secret_key": "a" * 36},
        {"jwt_secret_key": "   short-padded-secret   "},
    ]
    for override in invalid_cases:
        with pytest.raises(ValidationError):
            Settings(**_valid_prod_kwargs(**override))

    staging_http_cors = Settings(
        **_valid_prod_kwargs(app_env="staging", cors_origins=["http://staging.aegisgraph.internal"])
    )
    assert staging_http_cors.should_enable_api_docs is False

    with pytest.raises(ValidationError):
        Settings(app_env="development", cookie_samesite="none", cookie_secure=False)

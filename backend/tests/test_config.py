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

"""Shared pytest fixtures for AegisGraph backend tests."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    """Return isolated test configuration."""
    return Settings(
        app_env="test",
        log_level="WARNING",
        database_url="postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
        redis_url="redis://localhost:6379/0",
    )


@pytest.fixture
def test_client(test_settings: Settings) -> TestClient:
    """Return FastAPI TestClient using test settings."""
    application = create_app(settings_override=test_settings)
    with TestClient(application) as client:
        yield client

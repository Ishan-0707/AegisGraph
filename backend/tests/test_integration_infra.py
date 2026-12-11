"""Live infrastructure integration tests (PostgreSQL, pgvector, Redis, Alembic)."""

import os
from pathlib import Path

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text

from alembic import command
from app.core.config import Settings
from app.core.database import build_engine, check_database_health
from app.core.redis_client import check_redis_health
from app.main import create_app

RUN_INFRA_TESTS = os.getenv("RUN_INFRA_TESTS", "0") == "1"
pytestmark = pytest.mark.skipif(
    not RUN_INFRA_TESTS,
    reason="Set RUN_INFRA_TESTS=1 to run live PostgreSQL, Redis, and Alembic integration tests.",
)


def _live_settings() -> Settings:
    return Settings(
        app_env="test",
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0"),
    )


def test_live_postgres_pgvector_and_redis_connectivity() -> None:
    settings = _live_settings()
    engine = build_engine(settings.database_url)
    try:
        db_health = check_database_health(engine)
        assert db_health.status == "healthy", db_health.error
        assert db_health.pgvector_enabled is True
        assert db_health.pgvector_version is not None

        redis_health = check_redis_health(settings.redis_url)
        assert redis_health.status == "healthy", redis_health.error
    finally:
        engine.dispose()


def test_alembic_upgrade_and_downgrade_cycle() -> None:
    settings = _live_settings()
    backend_root = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(backend_root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_root / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", settings.database_url)

    engine = build_engine(settings.database_url)
    try:
        command.upgrade(alembic_cfg, "head")
        assert "system_metadata" in inspect(engine).get_table_names()

        command.downgrade(alembic_cfg, "base")
        assert "system_metadata" not in inspect(engine).get_table_names()

        command.upgrade(alembic_cfg, "head")
        assert "system_metadata" in inspect(engine).get_table_names()
        with engine.connect() as conn:
            ext = conn.execute(
                text("SELECT extname FROM pg_extension WHERE extname = 'vector'")
            ).scalar_one_or_none()
            assert ext == "vector"
    finally:
        engine.dispose()


def test_live_health_endpoints_with_running_dependencies() -> None:
    application = create_app(settings_override=_live_settings())
    with TestClient(application) as client:
        for path in ("/health", "/api/v1/health"):
            res = client.get(path)
            assert res.status_code == 200
            data = res.json()
            assert data["status"] == "healthy"
            assert data["services"]["database"]["pgvector_enabled"] is True
            assert data["services"]["redis"]["status"] == "healthy"

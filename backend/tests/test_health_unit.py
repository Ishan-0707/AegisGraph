"""Application startup, exception handling, and health endpoint unit tests."""

from fastapi import APIRouter
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult
from app.core.exceptions import AppError
from app.core.redis_client import RedisHealthResult
from app.main import create_app


def test_openapi_schema_loads(test_client: TestClient) -> None:
    response = test_client.get("/api/v1/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "AegisGraph"
    assert "/api/v1/health" in schema["paths"]
    assert "/api/v1/system/info" in schema["paths"]


def test_centralized_app_error_handler(test_settings: Settings) -> None:
    application = create_app(settings_override=test_settings)
    probe_router = APIRouter()

    @probe_router.get("/__test_error")
    def trigger_error() -> None:
        raise AppError("Probe failure", code="probe_failed", status_code=418)

    application.include_router(probe_router)
    with TestClient(application) as client:
        response = client.get("/__test_error")
        assert response.status_code == 418
        body = response.json()
        assert body["error"]["code"] == "probe_failed"
        assert body["error"]["message"] == "Probe failure"
        assert "request_id" in body["error"]


def test_health_reports_healthy_when_probes_succeed(
    monkeypatch,
    test_client: TestClient,
) -> None:
    monkeypatch.setattr(
        "app.modules.system.service.check_database_health",
        lambda _engine: DatabaseHealthResult(
            status="healthy",
            latency_ms=1.5,
            pgvector_enabled=True,
            pgvector_version="0.8.0",
        ),
    )
    monkeypatch.setattr(
        "app.modules.system.service.check_redis_health",
        lambda _url: RedisHealthResult(status="healthy", latency_ms=0.9),
    )

    for path in ("/health", "/api/v1/health"):
        response = test_client.get(path)
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "healthy"
        assert payload["services"]["database"]["pgvector_enabled"] is True
        assert payload["services"]["redis"]["status"] == "healthy"


def test_health_reports_503_when_redis_fails(
    monkeypatch,
    test_client: TestClient,
) -> None:
    monkeypatch.setattr(
        "app.modules.system.service.check_database_health",
        lambda _engine: DatabaseHealthResult(
            status="healthy",
            latency_ms=1.2,
            pgvector_enabled=True,
            pgvector_version="0.8.0",
        ),
    )
    monkeypatch.setattr(
        "app.modules.system.service.check_redis_health",
        lambda _url: RedisHealthResult(
            status="unhealthy",
            latency_ms=2001.0,
            error="Connection refused",
        ),
    )

    response = test_client.get("/api/v1/health")
    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["services"]["database"]["status"] == "healthy"
    assert payload["services"]["redis"]["status"] == "unhealthy"
    assert payload["services"]["redis"]["error"] == "Connection refused"


def test_health_reports_503_when_database_fails(
    monkeypatch,
    test_client: TestClient,
) -> None:
    monkeypatch.setattr(
        "app.modules.system.service.check_database_health",
        lambda _engine: DatabaseHealthResult(
            status="unhealthy",
            latency_ms=2002.0,
            pgvector_enabled=False,
            pgvector_version=None,
            error="could not connect to server",
        ),
    )
    monkeypatch.setattr(
        "app.modules.system.service.check_redis_health",
        lambda _url: RedisHealthResult(status="unhealthy", latency_ms=2001.0, error="timeout"),
    )

    response = test_client.get("/health")
    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "unhealthy"
    assert payload["services"]["database"]["status"] == "unhealthy"
    assert payload["services"]["database"]["pgvector_enabled"] is False

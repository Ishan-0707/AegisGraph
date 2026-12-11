"""System info endpoint unit tests."""

from fastapi.testclient import TestClient

from app.core.database import DatabaseHealthResult
from app.core.redis_client import RedisHealthResult


def test_system_info_returns_honest_phase1_modules(
    monkeypatch,
    test_client: TestClient,
) -> None:
    monkeypatch.setattr(
        "app.modules.system.service.check_database_health",
        lambda _engine: DatabaseHealthResult(
            status="healthy",
            latency_ms=1.1,
            pgvector_enabled=True,
            pgvector_version="0.8.0",
        ),
    )
    monkeypatch.setattr(
        "app.modules.system.service.check_redis_health",
        lambda _url: RedisHealthResult(status="healthy", latency_ms=0.7),
    )

    response = test_client.get("/api/v1/system/info")
    assert response.status_code == 200
    payload = response.json()
    assert payload["name"] == "AegisGraph"
    assert payload["api_version"] == "v1"
    assert payload["current_phase"] == 6
    assert len(payload["modules"]) == 10
    assert payload["modules"][0]["status"] == "active"
    assert payload["modules"][1]["status"] == "active"
    assert payload["modules"][2]["status"] == "active"
    assert payload["modules"][3]["status"] == "active"
    assert payload["modules"][4]["status"] == "active"
    assert payload["modules"][5]["status"] == "active"
    assert all(m["status"] == "not_implemented" for m in payload["modules"][6:])
